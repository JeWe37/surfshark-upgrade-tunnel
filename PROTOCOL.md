# Surfshark WireGuard V2 protocol

This documents the interoperable TCP subset recovered from the official WireGuard
components. It is separate from Surfshark’s Dausos protocol.

## Transport and client authentication

The control service accepts HTTPS on the WireGuard server’s public IP, TCP 27000,
with its Surfshark hostname as TLS SNI. The recovered client also supports QUIC
on UDP 51821; this helper implements TCP only.

Requests are POST /handshake and POST /check with raw binary bodies. Content-Type
is application/json, matching the official HTTP client despite the binary payload.
Let C be the registered client WireGuard key pair and S the server WG public key:

~~~text
mac_key       = X25519(C.private, S.public)
timestamp     = uint64_big_endian(Unix seconds)
X-Client-PubKey = base64_standard(C.public)
X-Request-Sig  = base64_standard(timestamp || HMAC-SHA256(mac_key, timestamp || body))
~~~

Both authentication headers use standard padded base64. This is classical client
authentication; it supplies no PQ authentication under a broken-ECC assumption.

Account registration is a prerequisite supplied by the existing WireGuard
configuration. The official client registers public keys through
POST /v1/account/users/public-keys and validates them through its /validate suffix,
with a pubKey JSON field and account authentication. This helper reads no account
token and makes neither account API call. Expired registrations require a renewed
provider configuration.

## PQ server authentication

For every request the helper generates a fresh random 32-byte challenge:

~~~text
request PQS-Hash  = base64url(challenge)
digest            = SHA256(challenge || raw_response_body)
response PQS-Hash = base64url(digest)
PQS-Signature     = base64url(ML-DSA-87.Sign(server_leaf_key, digest))
~~~

PQS fields use **padded URL-safe base64**. The signature is pure standardized
ML-DSA-87 over the 32-byte digest, with an empty context.

The server supplies an ML-DSA-87 leaf and intermediate in its TLS certificate
list, following its classical certificates. The helper:

1. Selects certificates with ML-DSA-87 public keys and certificate signatures.
2. Matches the leaf’s common name to the requested hostname or its single-label wildcard.
3. Verifies an exclusively ML-DSA-87 chain against the embedded root, including
   standard X.509 CA and validity constraints.
4. Verifies the response hash and ML-DSA signature before accepting key material.
   HTTP status is unsigned. Every non-200 response fails the operation.

Classical TLS certificate verification supplies no authentication decision.
Redirects, missing PQ authentication and verification failures are rejected.

The trust anchor is [surfshark-root.pem](surfshark-root.pem), the identical embedded
certificate recovered from the official Windows and macOS WireGuard components.
Its DER SHA256 is:

~~~text
34cf5b8b771034268ac3a6592e4b0b496f174155cfd2d5f30abc7c7f0b8f93e9
~~~

It is the Surfshark Root Certificate Authority, valid from 2025-12-04 through
2045-11-29. Trust in its provenance follows trust in those packages. Their
acquisition was not independently authenticated through a PQ or out-of-band
channel; the root’s self-signature alone does not establish that provenance.

## Binary frames

All integers are unsigned big-endian. A frame has this layout:

| Offset | Size | Meaning |
| --- | --- | --- |
| 0 | 1 | Message type |
| 1 | 32 | SHA256 checksum |
| 33 | 4 | Payload length |
| 37 | Payload length | Payload |

The checksum hashes the complete frame with bytes 1–32 zeroed. It is an integrity
check inside the PQ-authenticated response, not an independent authenticator.

Key payloads begin with a uint16 length of the following fields. Each field is a
one-byte type, uint16 value length, then that many value bytes:

| Field | Value |
| --- | --- |
| 1 | Algorithm byte 1 followed by an X25519 public key (32 bytes) |
| 2 | Algorithm byte 1 followed by a Kyber768 public key (1184 bytes) |
| 3 | Client WireGuard public key (32 bytes) |
| 4 | Kyber768 ciphertext (1088 bytes) |

The helper rejects malformed lengths, duplicate/unknown fields and unexpected
selected algorithms.

## Exchange and derivation

The client generates fresh ephemeral X25519 and Kyber768 key pairs for each
handshake. Request message type 1 contains fields 1, 2 and 3. Response message type
2 supplies the server’s field 1 and ciphertext field 4.

~~~text
dh     = X25519(client_ephemeral_private, server_ephemeral_public)
kem    = Kyber768.Decapsulate(client_ephemeral_private_KEM, server_ciphertext)
PSK    = SHAKE256(dh || kem, 32 bytes)
~~~

The actual binary dispatch selects CIRCL’s **Round-3 Kyber768**, rather than
standardized ML-KEM-768. The helper uses the matching open-source implementation.
ML-DSA-87 signatures and certificates interoperate with Go’s standardized ML-DSA.

The /check request uses message type 5 and a 66-byte payload:

~~~text
byte(32) || SHA256(PSK) || byte(32) || client_WG_public_key
~~~

Response type 6 has a one-byte boolean payload: 1 confirms the PSK and 0 reports a
mismatch. Its response is independently PQ-authenticated with a fresh challenge.
The helper checks confirmation before installing the PSK, and again afterward.

The signature binds the response’s server ephemeral key and KEM ciphertext to the
fresh challenge and authenticated server identity. The complete request transcript,
all WG credentials, HTTP status and HTTP headers are not explicitly PQ-signed.
The helper adds no invented transcript binding. Fixed algorithm selection,
expected message types and fresh challenges reject the tested downgrade/replay
cases; interoperability alone is not a complete protocol security proof.

## Kernel installation and lifecycle

Start the interface with a separate unshared random PSK. The helper uses wg show
to inspect the existing interface privately and wg set with the PSK passed through
stdin. No key files are written. Initial gating removes and recreates the selected
peer to clear existing transport sessions. It preserves the endpoint and AllowedIPs,
installs an unshared random PSK and sets persistent keepalive to 25 seconds.
On an active Linux interface this triggers an immediate WireGuard initiation.
The helper waits 300 ms before its first PQ request. This delay gives the server
time to process the initiation without requiring a successful handshake.
Empty or all-zero PSKs are rejected.

There is no classical bootstrap. In [two Frankfurt trials](testing/README.md#frankfurt-cold-start-tests),
PQ setup returned HTTP 500 until a WireGuard initiation was sent with an unshared
PSK. The server replied and the client did not complete that handshake. PQ setup
then succeeded on both addresses. The trials establish that a completed classical
session was unnecessary in those cases. The server-side trigger remains unknown.

No HTTP status, including 500, permits a session without the PQ exchange. Control
HTTPS stays on the existing underlay. Only wg subprocesses enter the namespace
named by --netns.

After signed confirmation the helper installs the negotiated PSK and a 25-second
keepalive. It checks server confirmation again and compares the kernel PSK with
the negotiated value before reporting success. Watch mode checks every 20 seconds
and renews every five minutes. A failed exchange, confirmation, or kernel key check
causes the helper to remove existing sessions and restore the gate before it
retries. Watch retries wait 20 seconds. One-shot failures exit with an error.
SIGINT and SIGTERM also restore the gate. Keepalive remains enabled while gated,
including after the helper exits. If gating itself fails the helper exits
with an error. An interrupted replacement may require reloading the initial gated
configuration. The server's maximum enforced PSK lifetime has not been established.

Ephemeral key pairs are regenerated on every exchange. Shared-secret buffers are
cleared where available, but Go/CIRCL key objects and temporary strings remain
managed memory; complete memory erasure is not guaranteed. The kernel retains the
installed PSK. The one-shot command performs no subsequent checking or renewal.

## Implementation provenance

Inspected releases: Linux 3.15.2, Windows 7.0.0999, macOS 4.31.0 (4704).
The installed Linux exchange was KEX-only. Windows/macOS shared wg-key-exchange
v0.2.0, surfshark-wg-key-exchange v0.3.0, CIRCL v1.6.3 and the embedded PQ root.
Their full authenticated protocol interoperates from this independent Linux helper.

[testing/audit.py](testing/audit.py) resolves the native KEM dispatch rather than
inferring it from library strings; its regression test retains fixed expectations
for the inspected macOS binary. See [testing/README.md](testing/README.md) for
investigation sources, validation instructions and measured results.
