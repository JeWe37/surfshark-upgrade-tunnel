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
kernel key mismatches, and failure without classical fallback on signed and
unsigned HTTP errors.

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
