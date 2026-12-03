#!/usr/bin/env python3
"""Static research aid, not a tunnel upgrader. Never executes inspected code."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile


def certificates(blob):
    return re.findall(rb"-----BEGIN CERTIFICATE-----\r?\n.*?-----END CERTIFICATE-----", blob, re.S)


def fingerprint(pem):
    der = base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
    return hashlib.sha256(der).hexdigest()


def self_signature(pem):
    # This proves consistency of a self-signed certificate, NOT its provenance.
    with tempfile.TemporaryDirectory(prefix="surfshark-audit-") as directory:
        path = Path(directory) / "candidate.pem"
        path.write_bytes(pem + b"\n")
        return subprocess.run(
            ["openssl", "verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
             "-check_ss_sig", "-trusted", str(path), str(path)],
            capture_output=True, check=False,
        ).returncode == 0


def inspect_macos(blob):
    """Resolve the actual KEM function pointer in the recovered x86_64 build."""
    if blob[:4] == b"\xca\xfe\xba\xbe":
        count = struct.unpack_from(">I", blob, 4)[0]
        slices = [struct.unpack_from(">IIIII", blob, 8 + 20 * i) for i in range(count)]
        matches = [(offset, size) for cpu, _, offset, size, _ in slices if cpu == 0x1000007]
        if len(matches) != 1:
            raise ValueError("expected one x86_64 Mach-O slice")
        offset, size = matches[0]
        blob = blob[offset:offset + size]
    if blob[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("expected a little-endian 64-bit Mach-O")
    sections, symtab = {}, None
    offset = 32
    for _ in range(struct.unpack_from("<I", blob, 16)[0]):
        command, size = struct.unpack_from("<II", blob, offset)
        if size < 8 or offset + size > len(blob):
            raise ValueError("invalid Mach-O load command")
        if command == 0x19:
            for i in range(struct.unpack_from("<I", blob, offset + 64)[0]):
                entry = offset + 72 + 80 * i
                name = blob[entry:entry + 16].rstrip(b"\0").decode()
                address, length, file_offset = struct.unpack_from("<QQI", blob, entry + 32)
                sections[name] = (address, length, file_offset)
        elif command == 2:
            symtab = struct.unpack_from("<IIII", blob, offset + 8)
        offset += size

    def at(address, size):
        for start, length, file_offset in sections.values():
            if start <= address and address + size <= start + length:
                position = file_offset + address - start
                return blob[position:position + size]
        raise ValueError("unmapped address")

    def u64(address):
        return struct.unpack("<Q", at(address, 8))[0]

    _, length, position = sections["__gopclntab"]
    pcln = blob[position:position + length]
    if pcln[:8] != bytes.fromhex("f1ffffff00000108"):
        raise ValueError("unsupported Go function-table format")
    count, _, _, names, _, _, _, table = struct.unpack_from("<8Q", pcln, 8)
    functions = {}
    for i in range(count):
        entry, record = struct.unpack_from("<II", pcln, table + 8 * i)
        name_offset = struct.unpack_from("<i", pcln, table + record + 4)[0]
        name_start = names + name_offset
        name = pcln[name_start:pcln.index(b"\0", name_start)].decode()
        functions[name] = entry
    if symtab is None:
        raise ValueError("missing native symbol table")
    position, count, strings, _ = symtab
    crosscall = None
    for i in range(count):
        name_offset, _, _, _, address = struct.unpack_from("<IBBHQ", blob, position + i * 16)
        name_start = strings + name_offset
        name = blob[name_start:blob.index(b"\0", name_start)]
        if name == b"_crosscall2":
            crosscall = address
    if crosscall is None:
        raise ValueError("missing crosscall2 relocation reference")
    text = crosscall - functions["crosscall2"]
    functions = {name: text + entry for name, entry in functions.items()}
    wrapper = "swamp.intservers.net/engineering-components/wg-key-exchange/sskem/kyber768.(*Scheme).GenerateNewKey"
    start = functions[wrapper]
    code = at(start, 64)
    instruction = code.index(b"\x48\x8b\x0d")
    displacement = struct.unpack_from("<i", code, instruction + 3)[0]
    slot = start + instruction + 7 + displacement
    itab = u64(slot)
    # Go interface method offset recovered from this wrapper's disassembly.
    if b"\x48\x8b\x49\x48\xff\xd1" not in code:
        raise ValueError("KEM wrapper changed; re-audit the interface dispatch")
    target = u64(itab + 0x48)
    targets = [name for name, address in functions.items() if address == target]
    if len(targets) != 1:
        raise ValueError("cannot resolve the KEM dispatch target")
    roots = certificates(blob)
    if len(roots) != 1:
        raise ValueError("expected exactly one embedded candidate certificate")
    return {
        "x86_64_sha256": hashlib.sha256(blob).hexdigest(),
        "kem_wrapper_address": hex(start), "kem_interface_slot": hex(slot),
        "kem_target_address": hex(target), "kem_target": targets[0],
        "mldsa_verifier_address": hex(functions[
            "swamp.intservers.net/engineering-components/certificates.(*MLDSA87Scheme).Verify"]),
        "candidate_root_der_sha256": fingerprint(roots[0]),
        "candidate_root_self_signature_valid": self_signature(roots[0]),
        "candidate_root_provenance_authenticated": False,
    }, roots[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("macos_wireguard_binary", type=Path)
    parser.add_argument("--windows-tunnel", type=Path)
    parser.add_argument("--write-candidate-root", type=Path)
    args = parser.parse_args()
    result, root = inspect_macos(args.macos_wireguard_binary.read_bytes())
    if args.windows_tunnel:
        windows = args.windows_tunnel.read_bytes()
        result["windows_tunnel_sha256"] = hashlib.sha256(windows).hexdigest()
        result["windows_contains_identical_candidate_root"] = root in certificates(windows)
    if args.write_candidate_root:
        # Refuse to overwrite anything, including a symlink.
        with args.write_candidate_root.open("xb") as output:
            output.write(root + b"\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
