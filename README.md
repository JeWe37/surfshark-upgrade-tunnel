# surfshark-upgrade-tunnel

Standalone Linux helper for Surfshark’s authenticated WireGuard extension:
Kyber768 + X25519 key establishment and ML-DSA-87 server authentication.

Start with an existing WireGuard interface and an already registered Surfshark
configuration. The helper manages the selected peer’s PSK and keepalive; existing
networking tools manage routes, DNS, MTU and firewalls.

## Build and install

Requires Go 1.27+ to build and WireGuard’s wg command at runtime. The optional
--netns flag also requires iproute2. No proprietary Surfshark component is required.

~~~sh
CGO_ENABLED=0 go build -trimpath -o surfshark-upgrade-tunnel .
sudo install -m 0755 surfshark-upgrade-tunnel /usr/local/bin/
~~~

## Run

~~~sh
sudo surfshark-upgrade-tunnel --wg-interface wg0 --server-name de-fra.prod.surfshark.com
sudo surfshark-upgrade-tunnel --wg-interface wg0 --server-name de-fra.prod.surfshark.com --watch
~~~

A hostname Endpoint in /etc/wireguard/wg0.conf supplies --server-name when omitted.
IP-only endpoints require the hostname explicitly. Network administration
privileges are needed for wg and socket marking with normal wg-quick routing.

The default invocation upgrades once and leaves the negotiated PSK installed.
--watch stays in the foreground, checks every 20 seconds, renews every five minutes,
and renegotiates after authenticated peer loss. It enables a 25-second WireGuard
keepalive. Errors and SIGINT/SIGTERM block the peer with an unshared random PSK and
clear old transport sessions.

## wg-quick

Generate a separate **unshared initial gate** with wg genpsk and insert it below.
Keep that gate in the configuration; do not enable SaveConfig. It blocks traffic
before PostUp runs. Use a single Surfshark peer for this setup.

~~~ini
[Interface]
PrivateKey = <already registered client private key>
Address = 10.14.0.2/32
PostUp = /usr/local/bin/surfshark-upgrade-tunnel --wg-interface %i

[Peer]
PublicKey = <server public key>
PresharedKey = <unshared random gate from wg genpsk>
AllowedIPs = 0.0.0.0/0
Endpoint = de-fra.prod.surfshark.com:51820
~~~

For ongoing renewal under systemd, replace PostUp with these lifecycle hooks:

~~~ini
PostUp = systemd-run --collect --service-type=exec --unit=surfshark-pq-%i /usr/local/bin/surfshark-upgrade-tunnel --wg-interface %i --watch
PreDown = systemctl stop surfshark-pq-%i
~~~

The service starts asynchronously while the initial gate blocks traffic.
Check its status for successful upgrade; a failure leaves the peer gated.

## wg-netns

With [dadevel/wg-netns](https://github.com/dadevel/wg-netns), run the upgrade hook
in the **host namespace** and point --netns at the namespace containing WireGuard.
HTTPS then uses the host connection while only wg enters the VPN namespace.

Save this as /etc/wireguard/surfshark.json, replacing the three key placeholders.
Generate its unshared initial gate with wg genpsk, just as above, and restrict
the profile’s permissions because it contains your private key.

~~~json
{
  "name": "ss-vpn",
  "base_netns": null,
  "managed": true,
  "dns-server": ["162.252.172.57", "149.154.159.92"],
  "post-up": [
    {
      "host-namespace": true,
      "command": "/usr/local/bin/surfshark-upgrade-tunnel --netns ss-vpn --wg-interface wg0 --server-name de-fra.prod.surfshark.com"
    }
  ],
  "interfaces": [
    {
      "name": "wg0",
      "address": ["10.14.0.2/32"],
      "private-key": "<already registered client private key>",
      "peers": [
        {
          "public-key": "<server public key>",
          "preshared-key": "<unshared random gate from wg genpsk>",
          "endpoint": "de-fra.prod.surfshark.com:51820",
          "allowed-ips": ["0.0.0.0/0"]
        }
      ]
    }
  ]
}
~~~

~~~sh
sudo chmod 600 /etc/wireguard/surfshark.json
sudo wg-netns up surfshark
sudo ip netns exec ss-vpn curl https://example.com
sudo wg-netns down surfshark
~~~

For ongoing renewal, replace the post-up command with:

~~~text
systemd-run --collect --service-type=exec --unit=surfshark-pq-ss-vpn /usr/local/bin/surfshark-upgrade-tunnel --netns ss-vpn --wg-interface wg0 --server-name de-fra.prod.surfshark.com --watch
~~~

Also add this top-level hook so renewal stops before namespace teardown:

~~~json
"pre-down": [
  {"host-namespace": true, "command": "systemctl stop surfshark-pq-ss-vpn"}
]
~~~

Leave base_netns as null for this example and invoke wg-netns from the host.
Only processes explicitly started inside ss-vpn use its tunnel.

[Protocol and trust assumptions](PROTOCOL.md) · [Tests and investigation](testing/README.md)
