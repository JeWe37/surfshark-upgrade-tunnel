#!/usr/bin/env python3
"""Privileged, isolated test harness. Never activates the NetworkManager profile."""
import base64
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

NAMESPACE, INTERFACE = "ss-pq-test", "ss-pq-wg"
STATE = Path("/run/surfshark-pq-test.json")
DNS_DIRECTORY = Path("/etc/netns") / NAMESPACE
CACHE = Path("/home/jewe37/.config/Surfshark/cache.json")


def command(*args, data=None):
    # Never echo command input or captured output: either may contain a WG key.
    result = subprocess.run(args, input=data, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args[:3])} failed (exit {result.returncode})")
    return result.stdout.strip()


def wg(*args):
    return command("ip", "netns", "exec", NAMESPACE, "wg", *args)


def routing():
    return tuple(json.loads(command("ip", "-j", *args)) for args in (
        ("route", "show", "table", "all"), ("-6", "route", "show", "table", "all"),
        ("rule", "show"), ("-6", "rule", "show")))


def host_reachable():
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=4):
            return True
    except OSError:
        return False


def saved_peer():
    metadata = command("nmcli", "-g", "wireguard.peers", "connection", "show", "surfshark_wg").replace("\\", "")
    peers = [part.strip() for part in metadata.split(",") if "0.0.0.0/0" in part]
    if len(peers) != 1:
        raise RuntimeError("expected exactly one default-route peer in the saved surfshark_wg profile")
    public = peers[0].split()[0]
    match = re.search(r"\bendpoint=([^\s]+)", peers[0])
    if match is None or len(base64.b64decode(public, validate=True)) != 32:
        raise RuntimeError("invalid saved peer metadata")
    endpoint = match[1]
    host_ip, port = endpoint.rsplit(":", 1)
    ipaddress.IPv4Address(host_ip)
    if not 1 <= int(port) <= 65535:
        raise RuntimeError("invalid WireGuard endpoint port")
    servers = json.loads(CACHE.read_text())["/v5/server/clusters/all"]["value"]
    names = {s["connectionName"] for s in servers if s.get("pubKey") == public}
    if len(names) != 1:
        raise RuntimeError("cannot match the saved peer to a public Surfshark hostname")
    private = command("nmcli", "--show-secrets", "-g", "wireguard.private-key", "connection", "show", "surfshark_wg")
    if len(base64.b64decode(private, validate=True)) != 32:
        raise RuntimeError("saved WireGuard private key unavailable")
    client_public = command("wg", "pubkey", data=private + "\n")
    active = command("wg", "show", "all", "public-key")
    if any(client_public in line.split() for line in active.splitlines()):
        raise RuntimeError("the saved client key is already active on a host WireGuard interface")
    return private, {"namespace": NAMESPACE, "interface": INTERFACE,
                     "hostname": names.pop(), "endpoint": endpoint, "peer": public}


def remove():
    read_state()
    if command("ip", "netns", "pids", NAMESPACE):
        raise RuntimeError("test namespace still has processes; stop those processes first")
    command("ip", "netns", "delete", NAMESPACE)
    (DNS_DIRECTORY / "resolv.conf").unlink(missing_ok=True)
    DNS_DIRECTORY.rmdir()
    STATE.unlink(missing_ok=True)


def read_state():
    status = STATE.lstat()
    if status.st_uid != 0 or status.st_mode & 0o022 or STATE.is_symlink():
        raise RuntimeError("test state must be a root-owned, non-writable regular file")
    state = json.loads(STATE.read_text())
    if state.get("namespace") != NAMESPACE or state.get("interface") != INTERFACE:
        raise RuntimeError("unexpected namespace state; refusing to change it")
    return state


def setup():
    if STATE.exists() or STATE.is_symlink() or DNS_DIRECTORY.exists():
        raise RuntimeError("test state already exists; use status/down before recreating it")
    if NAMESPACE in [line.split()[0] for line in command("ip", "netns", "list").splitlines()]:
        raise RuntimeError("test namespace already exists")
    existing = json.loads(command("ip", "-j", "link", "show"))
    if any(link["ifname"] == INTERFACE for link in existing):
        raise RuntimeError("test interface name already exists on the host")
    private, state = saved_peer()
    before, reachable_before = routing(), host_reachable()
    created_namespace = created_interface = dns_created = state_created = False
    try:
        command("ip", "netns", "add", NAMESPACE)
        created_namespace = True
        # Create DOWN in the host, so only the encrypted UDP socket uses its routes.
        command("ip", "link", "add", "dev", INTERFACE, "type", "wireguard")
        created_interface = True
        command("ip", "link", "set", "dev", INTERFACE, "netns", NAMESPACE)
        created_interface = False
        gate = base64.b64encode(os.urandom(32)).decode()
        config = (f"[Interface]\nPrivateKey = {private}\nFwMark = 0\n"
                  f"[Peer]\nPublicKey = {state['peer']}\nPresharedKey = {gate}\n"
                  f"Endpoint = {state['endpoint']}\nAllowedIPs = 0.0.0.0/0\n")
        command("ip", "netns", "exec", NAMESPACE, "wg", "setconf", INTERFACE, "/dev/stdin", data=config)
        del private, config, gate
        command("ip", "-n", NAMESPACE, "link", "set", "lo", "up")
        command("ip", "-n", NAMESPACE, "address", "add", "10.14.0.2/32", "dev", INTERFACE)
        command("ip", "-n", NAMESPACE, "link", "set", "dev", INTERFACE, "mtu", "1420", "up")
        command("ip", "-n", NAMESPACE, "route", "add", "default", "dev", INTERFACE)
        DNS_DIRECTORY.parent.mkdir(exist_ok=True)
        DNS_DIRECTORY.mkdir()
        dns_created = True
        with (DNS_DIRECTORY / "resolv.conf").open("x") as output:
            output.write("nameserver 162.252.172.57\nnameserver 149.154.159.92\n")
        if routing() != before:
            raise RuntimeError("host routing changed during setup; removing the test namespace")
        if reachable_before and not host_reachable():
            raise RuntimeError("host connectivity check failed after setup; removing the test namespace")
        state["host_routes_and_rules_unchanged"] = True
        state["host_tcp_reachable_before"] = reachable_before
        with STATE.open("x") as output:
            state_created = True
            json.dump(state, output)
    except BaseException:
        if created_interface:
            subprocess.run(["ip", "link", "delete", "dev", INTERFACE], capture_output=True)
        if created_namespace:
            subprocess.run(["ip", "netns", "delete", NAMESPACE], capture_output=True)
        if dns_created:
            (DNS_DIRECTORY / "resolv.conf").unlink(missing_ok=True)
            DNS_DIRECTORY.rmdir()
        if state_created:
            STATE.unlink(missing_ok=True)
        raise
    print(f"Created {NAMESPACE}/{INTERFACE}; host routes/rules unchanged. The tunnel starts with a random, unshared PSK.")
    return state


def probe(state):
    psk = wg("show", INTERFACE, "preshared-keys").split()[1]
    result = {k: v for k, v in state.items() if k != "peer"}
    result["nonzero_kernel_psk"] = psk not in ["(none)", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
    result["psk_authentication_verified_by_probe"] = False  # Nonzero alone proves nothing about negotiation.
    del psk
    ip = state["endpoint"].rsplit(":", 1)[0]
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Collect public evidence; Go verifies PQ authentication separately.
        with socket.create_connection((ip, 27000), timeout=8) as tcp:
            with context.wrap_socket(tcp, server_hostname=state["hostname"]) as stream:
                result["certificates"] = [c.public_bytes() for c in stream._sslobj.get_unverified_chain()]
                result["nonce"] = base64.urlsafe_b64encode(os.urandom(32)).decode()
                stream.sendall((f"GET / HTTP/1.1\r\nHost: {state['hostname']}\r\n"
                                f"PQS-Hash: {result['nonce']}\r\nConnection: close\r\n\r\n").encode())
                response = http.client.HTTPResponse(stream)
                response.begin()
                result["status"] = response.status
                result["headers"] = dict(response.getheaders())
                result["body"] = base64.b64encode(response.read(65537)).decode()
    except (OSError, http.client.HTTPException) as error:
        result["error"] = str(error)
    fd, path = tempfile.mkstemp(prefix="surfshark-live-check-", suffix=".json", dir="/tmp")
    os.fchmod(fd, 0o644)  # Only public certificates, challenges and responses are saved.
    with os.fdopen(fd, "w") as output:
        json.dump(result, output)
    print("Wrote public diagnostic evidence to", path)
    print(json.dumps({k: v for k, v in result.items() if k not in ["certificates", "nonce", "headers", "body"]}, indent=2))


def bootstrap(state):
    """Materialize the registered server peer, allowing only its control address."""
    before, reachable_before = routing(), host_reachable()
    # Keep the existing private key in kernel memory. Removing/readding the peer
    # afterward clears any classical transport sessions, not just its PSK.
    endpoint, peer = state["endpoint"], state["peer"]
    gate = base64.b64encode(os.urandom(32)).decode()
    handshake = False
    try:
        wg("set", INTERFACE, "peer", peer, "allowed-ips", "10.14.0.1/32",
           "preshared-key", "/dev/null")
        subprocess.run(["ip", "netns", "exec", NAMESPACE, "/usr/bin/python3", "-c",
                        "import socket; socket.create_connection(('10.14.0.1', 27000), timeout=5).close()"],
                       capture_output=True, timeout=7)
        handshake = int(wg("show", INTERFACE, "latest-handshakes").split()[1]) != 0
    finally:
        wg("set", INTERFACE, "peer", peer, "remove")
        command("ip", "netns", "exec", NAMESPACE, "wg", "set", INTERFACE,
                "peer", peer, "endpoint", endpoint, "allowed-ips", "0.0.0.0/0",
                "preshared-key", "/dev/stdin", data=gate + "\n")
    result = {"classical_bootstrap_handshake": handshake,
              "classical_sessions_removed": True,
              "random_psk_gate_restored": True,
              "host_routes_and_rules_unchanged": routing() == before,
              "host_tcp_reachable": host_reachable()}
    print(json.dumps(result, indent=2))
    if not result["host_routes_and_rules_unchanged"] or reachable_before and not result["host_tcp_reachable"]:
        raise RuntimeError("host connectivity verification failed")


def verify(state, renewal=True):
    """Exercise the standalone binary, keeping only public boolean results."""
    binary = "/tmp/surfshark-upgrade-tunnel"
    args = [binary, "--netns", NAMESPACE, "--wg-interface", INTERFACE,
            "--server-name", state["hostname"]]
    before, reachable_before = routing(), host_reachable()
    fd, path = tempfile.mkstemp(prefix="surfshark-verification-", suffix=".json", dir="/tmp")
    os.fchmod(fd, 0o644)
    result = {"namespace": NAMESPACE, "stage": "starting"}
    def save():
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        os.write(fd, json.dumps(result, indent=2).encode())
        os.fsync(fd)
    def psk():
        value = wg("show", INTERFACE, "preshared-keys").split()[1]
        if value in ["(none)", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]:
            raise RuntimeError("missing kernel PSK")
        return value
    def traffic(retry=True):
        for number in range(3 if retry else 1):
            if number:
                time.sleep(2)  # Bound retries for initial WG handshake/rate limiting.
            attempt = subprocess.run(["ip", "netns", "exec", NAMESPACE, "ping", "-n", "-c", "2", "-W", "3", "1.1.1.1"],
                                     capture_output=True, timeout=10)
            if attempt.returncode == 0:
                return True
        return False
    def upgrade():
        attempt = subprocess.run(args, capture_output=True, timeout=30)
        if attempt.returncode:
            # The standalone helper prints only errors and confirmation text;
            # never copy nmcli or wg secret-bearing stdout into public results.
            raise RuntimeError("standalone upgrade: " + attempt.stderr.decode(errors="replace").strip()[:1000])
    child = None
    def assert_running():
        if child.poll() is not None:
            diagnostics = child.communicate()[1].decode(errors="replace").strip()
            result["watch_diagnostics"] = diagnostics[-2000:]
            raise RuntimeError("standalone renewal process exited: " + diagnostics.splitlines()[-1] if diagnostics else "standalone renewal process exited")
    try:
        save()
        print("Writing boolean verification results to", path, flush=True)
        upgrade()
        first = psk()
        result.update(nonzero_negotiated_kernel_psk=True, first_tunnel_traffic=traffic())
        upgrade()
        second = psk()
        result.update(reconnection_changed_psk=first != second, reconnected_tunnel_traffic=traffic())
        del first, second
        child = subprocess.Popen(args + ["--watch"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        time.sleep(3)
        assert_running()
        initial = psk()
        result.update(stage="waiting for automatic five-minute renewal" if renewal else "checking shutdown",
                      watch_tunnel_traffic=traffic())
        save()
        print("Initial installation, traffic and reconnection checked." +
              (" Waiting about five minutes for renewal." if renewal else " Checking shutdown."), flush=True)
        # Poll privately; a changed kernel key after the initial exchange proves
        # that the watch process performed another installation.
        deadline = time.monotonic() + (325 if renewal else 0)
        started = time.monotonic()
        changes = []
        renewed = False
        while time.monotonic() < deadline:
            assert_running()
            current = psk()
            if current != initial:
                elapsed = round(time.monotonic() - started, 1)
                changes.append(elapsed)
                initial = current
                if elapsed >= 295:
                    renewed = True
                    break
            time.sleep(2)
        del initial
        if renewal:
            del current
            result.update(automatic_renewal_changed_psk=renewed, kernel_psk_change_times_seconds=changes,
                          renewed_tunnel_traffic=traffic())
        child.terminate()
        _, diagnostics = child.communicate(timeout=15)
        result["authenticated_confirmation_events"] = diagnostics.count(b"Kyber768 + ML-DSA-87 upgrade confirmed")
        child = None
        result.update(stop_blocks_tunnel_traffic=not traffic(retry=False),
                      old_transport_session_cleared=int(wg("show", INTERFACE, "latest-handshakes").split()[1]) == 0,
                      host_routes_and_rules_unchanged=routing() == before,
                      host_tcp_reachable=host_reachable(), stage="complete")
        save()
        print(json.dumps(result, indent=2), flush=True)
        required = ["nonzero_negotiated_kernel_psk", "first_tunnel_traffic", "reconnection_changed_psk",
                    "reconnected_tunnel_traffic", "watch_tunnel_traffic", "stop_blocks_tunnel_traffic",
                    "old_transport_session_cleared", "host_routes_and_rules_unchanged", "host_tcp_reachable"]
        if renewal:
            required += ["automatic_renewal_changed_psk", "renewed_tunnel_traffic"]
        if not all(result[field] for field in required):
            raise RuntimeError("a verification check failed; inspect the public boolean results")
    except BaseException as error:
        result.update(stage="failed", error=str(error))
        save()
        raise
    finally:
        if child is not None:
            child.terminate()
            try:
                child.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()
        os.close(fd)
    if not result["host_routes_and_rules_unchanged"] or reachable_before and not result["host_tcp_reachable"]:
        raise RuntimeError("host connectivity verification failed")


def main():
    if os.geteuid() != 0:
        raise RuntimeError("run this script with sudo from your terminal; the agent runner cannot elevate")
    for binary in ["ip", "wg", "nmcli"]:
        if shutil.which(binary) is None:
            raise RuntimeError(f"missing {binary}")
    action = sys.argv[1] if len(sys.argv) == 2 else ""
    if action == "up":
        state = setup()
        probe(state)
    elif action == "probe":
        probe(read_state())
    elif action == "bootstrap":
        bootstrap(read_state())
    elif action == "verify":
        verify(read_state())
    elif action == "verify-short":
        verify(read_state(), renewal=False)
    elif action == "status":
        print(json.dumps(read_state(), indent=2))
        print(command("ip", "-n", NAMESPACE, "-brief", "link"))
    elif action == "down":
        remove()
        print("Removed the isolated test namespace and its DNS file.")
    else:
        raise RuntimeError("usage: namespace-test.py up|bootstrap|verify|verify-short|probe|status|down")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError) as error:
        print(f"namespace test: {error}", file=sys.stderr)
        sys.exit(1)
