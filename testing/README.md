# Tests and investigation

Run commands below from the repository root. Go tests stay in main_test.go beside
the implementation so they can exercise its unexported protocol and authentication
code. Python investigation scripts and their tests live here. Generated reports,
bytecode, proprietary packages and captured traffic are not committed.

## Local checks

~~~sh
go test -count=1 -race ./...
go vet ./...
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s testing -p 'test_*.py'
~~~

The Go mock peers perform real Kyber encapsulation, X25519 and ML-DSA signatures.
Negative cases cover bad signatures, modified authenticated bodies, replayed
responses, wrong identities/roots, classical-only certificates, missing PQ
authentication, downgrade selections and malformed frames. Other checks cover
namespace command scoping, rejection of disabled PSKs, gating after cancellation,
kernel key mismatches, the gated keepalive and startup delay, and failure
without classical fallback on signed and unsigned HTTP errors.

Python checks exercise namespace setup rollback and static evidence handling.
The audit tests need an OpenSSL version supporting ML-DSA; OpenSSL is an
investigation dependency only.

## Static binary audit

audit.py never executes the inspected code. It extracts the embedded root and
resolves the actual Kyber function pointer in the inspected macOS WireGuard binary.
It can also compare the root with an extracted Windows tunnel.dll.

~~~sh
python3 testing/audit.py /path/to/macos-wireguard-binary --windows-tunnel /path/to/tunnel.dll
SURFSHARK_AUDIT_MAC_FILE=/path/to/macos-wireguard-binary PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s testing -p 'test_audit.py'
~~~

The regression expectations target macOS 4.31.0 (4704). A changed official binary
requires re-auditing those expectations, rather than blindly updating hashes.
Protocol, trust-anchor fingerprint and platform/module versions are documented
in [PROTOCOL.md](../PROTOCOL.md).

Starting research sources:

- [omarchy-surfshark](https://github.com/nenadjokic/omarchy-surfshark): Linux daemon/IPC investigation.
- [Wiregen](https://github.com/Incognito-Coder/Wiregen): account API and WG peer registration.
- [wgephemeralpeer](https://github.com/mullvad/wgephemeralpeer): standalone upgrade-helper UX.
- [telio-pq](https://github.com/NordSecurity/libtelio/tree/main/crates/telio-pq): provider-specific PQ exchange reference.

Raw packages/disassembly from this investigation remain outside the repository
under /tmp/surfshark-research on the original machine.

## Isolated live harness

namespace-test.py is machine-specific. Review its saved profile/cache paths before
using it elsewhere. It requires root, Python, iproute2, wg and nmcli, and reuses the
saved surfshark_wg NetworkManager profile without activating it. These are harness
dependencies; the standalone helper never calls NetworkManager.

~~~sh
CGO_ENABLED=0 go build -trimpath -o /tmp/surfshark-upgrade-tunnel .
sudo python3 testing/namespace-test.py up
sudo python3 testing/namespace-test.py verify
sudo python3 testing/namespace-test.py verify-short
sudo python3 testing/namespace-test.py status
sudo python3 testing/namespace-test.py down
~~~

up creates ss-pq-test/ss-pq-wg with address 10.14.0.2/32, a namespace-only default
route and namespace-only DNS. Its encrypted UDP socket retains the host namespace,
following [WireGuard’s documented namespace design](https://www.wireguard.com/netns/).
An unshared random PSK blocks traffic initially. The harness compares host IPv4/
IPv6 routes/rules before and after setup, checks host TCP connectivity, refuses
existing test resources and rolls back partial setup failure. It does not change
host DNS, physical interfaces, forwarding or firewalls.

verify exercises kernel PSK installation, tunnel traffic, reconnection, five-minute
renewal and shutdown gating. verify-short skips the renewal wait. probe collects
public certificates/challenges/responses. The separate Python bootstrap diagnostic
uses classical WireGuard and is outside the helper's PQ-only policy. Skip this
diagnostic when testing that policy. Reports are written to unique files under /tmp, containing no account
tokens, private keys or PSKs. A nonzero initial gate is not proof of negotiation.
down refuses a namespace with running processes.

Two Go checks are separately opt-in:

~~~sh
SURFSHARK_CAPTURE=/path/to/public-response.json go test -count=1 -run '^TestCapturedServerResponse$' .
SURFSHARK_LIVE_STATE=/run/surfshark-pq-test.json go test -count=1 -run '^TestLiveExchange$' .
~~~

The live exchange reads the saved registered key through nmcli in memory and changes
the server-side PSK without installing a kernel key. Only run it with the peer
isolated and gated; do not run it alongside an active tunnel or --watch process.
Always use -count=1 for live tests to disable Go’s result cache.

## Frankfurt cold-start tests

On 2026-12-12, a temporary harness used the v0.2.0 exchange code (commit
`5a5f419`) and one newly registered WireGuard identity. Both addresses resolved
from `de-fra.prod.surfshark.com`. The identity had never sent a WireGuard packet
before the first trial. The second trial reused that identity on a different IP.

| Endpoint | Initial HTTPS-only attempts | After one gated initiation | Later HTTPS-only exchange |
| --- | --- | --- | --- |
| 89.117.104.37 | 4 × HTTP 500 | PQ succeeded in 0.19 s | Succeeded |
| 91.239.157.184 | 2 × HTTP 500 | PQ succeeded in 0.23 s | Succeeded |

The first three attempts on the first IP were 20 seconds apart, followed by a
final retry just before the gated trial. The second IP had one 20-second retry.
The error bodies passed ML-DSA verification. The HTTP status itself is unsigned.

For each IP an isolated wireguard-go peer with empty AllowedIPs and a random
unshared PSK sent one initiation to UDP 51820. It received one response,
completed no handshake and sent zero transport packets. That peer was closed.
The next HTTPS exchange on TCP 27000 passed ML-DSA verification and both PSK
checks. Times above cover that exchange only. A fresh userspace peer completed
a WireGuard handshake with the negotiated PSK. No application traffic was sent.

The results support trying a gated initiation on cold start. A completed
classical session was unnecessary. The same key was used on both IPs and
the order was fixed, so the trials cannot isolate timing or prove a universal
server requirement. This tested the exchange and userspace WireGuard separately
from the Linux helper's interface management.

### v0.2.1 Linux verification

On 2026-12-12 the candidate binary ran with kernel WireGuard and the system
`wg` command in disposable network namespaces. A temporary relay forwarded
WireGuard datagrams and control TLS to two other Frankfurt addresses. The
namespaces had no default route and the test sent no application traffic.
Both runs reused the registered test identity.

| Endpoint | Mode | Initiation to control TCP | PQ confirmation from start | Kernel handshake from start |
| --- | --- | --- | --- | --- |
| 185.104.184.229 | One-shot | 0.301 s | 0.686 s | 5.513 s |
| 146.70.36.123 | Watch | 0.301 s | 0.613 s | 5.422 s |

Both servers replied to the gated initiation. Neither handshake completed
until the helper installed the negotiated key and WireGuard retried. The
only outbound transport packet in each run was an empty keepalive. After
SIGTERM on the watcher and in a separate simulated control connection failure,
the kernel had the unshared PSK, no completed handshake and a 25-second
keepalive. These checks cover startup and shutdown, not long-term renewal.

## Historical measurements before removal of classical bootstrap

On 2026-12-03, de-fra.prod.surfshark.com (89.117.104.15) completed real
Kyber768/X25519 exchanges with ML-DSA-87 certificate-chain and nonce-bound response
verification. A nonzero negotiated kernel PSK, tunnel traffic, reconnection with
fresh keys, automatic renewal at the five-minute boundary and traffic blocking/
old-session removal after SIGTERM were verified. The timed run recorded sixteen
authenticated confirmations and a PSK change 296.4 seconds after its post-start
measurement began.

An immediate reconnection ping failed in that timed run. A subsequent short run
passed every check with bounded WireGuard-startup retries. Host routes/rules stayed
unchanged and host TCP connectivity remained available in both runs. Local Go
tests with the race detector, go vet and all seven Python tests (including the
official macOS binary fixture when provided) passed.

These are interoperability and regression results, not a complete protocol
security audit. Server maximum PSK/registration lifetimes and operation beyond
the measured session have not been established. The wg-netns README example was
checked against its configuration parser and hook implementation; it was not
activated on the host as part of this repository cleanup.
