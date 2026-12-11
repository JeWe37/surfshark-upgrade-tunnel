package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

func testCertificate(t *testing.T, name string, parent *x509.Certificate, signer crypto.Signer, ca bool) (*x509.Certificate, *mldsa.PrivateKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// Test peer uses genuine Kyber encapsulation, X25519 and ML-DSA signatures.
// It verifies client authentication and confirms the independently derived PSK.
func testPeer(t *testing.T, mode string) *exchange {
	t.Helper()
	root, rootKey := testCertificate(t, "test root", nil, nil, true)
	intermediate, intermediateKey := testCertificate(t, "test intermediate", root, rootKey, true)
	leaf, leafKey := testCertificate(t, "*.prod.surfshark.com", intermediate, intermediateKey, false)
	clientWG, _ := ecdh.X25519().GenerateKey(rand.Reader)
	serverWG, _ := ecdh.X25519().GenerateKey(rand.Reader)
	macKey, _ := serverWG.ECDH(clientWG.PublicKey())
	var checks int
	var expectedPSK, previousBody []byte
	var previousHeaders http.Header
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 65537))
		if err != nil {
			t.Error(err)
			return
		}
		sig, _ := b64.DecodeString(r.Header.Get("X-Request-Sig"))
		pub, _ := b64.DecodeString(r.Header.Get("X-Client-PubKey"))
		if len(sig) != 40 || !bytes.Equal(pub, clientWG.PublicKey().Bytes()) {
			t.Error("incorrect request credentials")
			return
		}
		mac := hmac.New(sha256.New, macKey)
		mac.Write(sig[:8])
		mac.Write(body)
		if !hmac.Equal(mac.Sum(nil), sig[8:]) || time.Since(time.Unix(int64(be.Uint64(sig)), 0)).Abs() > 30*time.Second {
			t.Error("incorrect request MAC/timestamp")
			return
		}
		var response []byte
		switch r.URL.Path {
		case "/handshake":
			data, err := payload(body, 1)
			if err != nil {
				t.Error(err)
				return
			}
			fields, err := keyFields(data)
			if err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(fields[3], pub) || len(fields[1]) != 33 || fields[1][0] != 1 || len(fields[2]) != 1185 || fields[2][0] != 1 {
				t.Error("incorrect key fields")
				return
			}
			curve, _ := ecdh.X25519().GenerateKey(rand.Reader)
			clientCurve, err := ecdh.X25519().NewPublicKey(fields[1][1:])
			if err != nil {
				t.Error(err)
				return
			}
			dh, err := curve.ECDH(clientCurve)
			if err != nil {
				t.Error(err)
				return
			}
			kem, err := kyber768.Scheme().UnmarshalBinaryPublicKey(fields[2][1:])
			if err != nil {
				t.Error(err)
				return
			}
			ct, ss, err := kyber768.Scheme().Encapsulate(kem)
			if err != nil {
				t.Error(err)
				return
			}
			kdf := sha3.NewSHAKE256()
			kdf.Write(dh)
			kdf.Write(ss)
			expectedPSK = make([]byte, 32)
			io.ReadFull(kdf, expectedPSK)
			fieldsBytes := append(field(1, append([]byte{1}, curve.PublicKey().Bytes()...)), field(4, ct)...)
			if mode == "downgrade-algorithm" {
				fieldsBytes[3] = 0
			}
			data = make([]byte, 2)
			be.PutUint16(data, uint16(len(fieldsBytes)))
			response = message(2, append(data, fieldsBytes...))
			if mode == "downgrade-message" {
				response = message(0, append(data, fieldsBytes...))
			}
		case "/check":
			data, err := payload(body, 5)
			if err != nil {
				t.Error(err)
				return
			}
			h := sha256.Sum256(expectedPSK)
			if len(data) != 66 || data[0] != 32 || !hmac.Equal(data[1:33], h[:]) || data[33] != 32 || !bytes.Equal(data[34:], pub) {
				t.Error("client and server derived different PSKs")
				return
			}
			checks++
			response = message(6, []byte{1})
			if mode == "mismatch" || mode == "post-install-mismatch" && checks == 2 {
				response = message(6, []byte{0})
			}
		default:
			t.Error("unexpected protocol path")
			return
		}
		if mode == "replay" && previousHeaders != nil {
			for k, v := range previousHeaders {
				w.Header()[k] = v
			}
			w.Write(previousBody)
			return
		}
		nonce, _ := base64.URLEncoding.DecodeString(r.Header.Get("PQS-Hash"))
		if len(nonce) != 32 {
			t.Error("invalid challenge")
			return
		}
		if mode == "wrong-nonce" {
			nonce[0] ^= 1
		}
		digest := sha256.Sum256(append(nonce, response...))
		signature, err := leafKey.Sign(rand.Reader, digest[:], crypto.Hash(0))
		if err != nil {
			t.Error(err)
			return
		}
		if mode == "bad-signature" {
			signature[0] ^= 1
		}
		if mode == "modified-signed-body" {
			response[len(response)-1] ^= 1
			digest = sha256.Sum256(append(nonce, response...))
		}
		if mode != "missing-authentication" && mode != "unsigned-server-error" {
			w.Header().Set("PQS-Hash", base64.URLEncoding.EncodeToString(digest[:]))
			w.Header().Set("PQS-Signature", base64.URLEncoding.EncodeToString(signature))
		}
		previousHeaders, previousBody = w.Header().Clone(), bytes.Clone(response)
		if strings.HasSuffix(mode, "server-error") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		w.Write(response)
	}))
	server.StartTLS()
	t.Cleanup(server.Close)
	if mode != "classical-only" {
		server.TLS.Certificates[0].Certificate = append(server.TLS.Certificates[0].Certificate, leaf.Raw, intermediate.Raw)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	if mode == "untrusted-root" {
		root, _ = testCertificate(t, "rogue root", nil, nil, true)
	}
	host := "de-fra.prod.surfshark.com"
	if mode == "wrong-identity" {
		host = "de-fra.other.surfshark.com"
	}
	return &exchange{client: client, address: strings.TrimPrefix(server.URL, "https://"), host: host, root: root, public: clientWG.PublicKey().Bytes(), macKey: macKey}
}

func TestAuthenticatedExchange(t *testing.T) {
	e := testPeer(t, "")
	for i := 0; i < 2; i++ { // Reconnect/rekey creates fresh ephemeral keys.
		psk, err := e.handshake(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(psk) != 32 || bytes.Equal(psk, make([]byte, 32)) {
			t.Fatal("invalid PSK")
		}
		if err = e.check(context.Background(), psk); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectUnauthenticatedExchange(t *testing.T) {
	for _, mode := range []string{"bad-signature", "modified-signed-body", "wrong-nonce", "missing-authentication", "classical-only", "untrusted-root", "wrong-identity", "downgrade-message", "downgrade-algorithm"} {
		t.Run(mode, func(t *testing.T) {
			e := testPeer(t, mode)
			if _, err := e.handshake(context.Background()); err == nil {
				t.Fatal("accepted invalid exchange")
			}
		})
	}
}

func TestRejectReplay(t *testing.T) {
	e := testPeer(t, "replay")
	if _, err := e.handshake(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handshake(context.Background()); err == nil {
		t.Fatal("accepted replay with a fresh challenge")
	}
}

func TestEmbeddedRoot(t *testing.T) {
	block, _ := pem.Decode(rootPEM)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if root.SignatureAlgorithm != x509.MLDSA87 {
		t.Fatal("wrong root signature algorithm")
	}
	if err = root.CheckSignatureFrom(root); err != nil {
		t.Fatal(err)
	}
}

func TestPQSEncoding(t *testing.T) {
	if pqs64.EncodeToString([]byte{0xfb, 0xff}) != "-_8=" {
		t.Fatal("PQS fields must use padded URL base64")
	}
}

func TestCapturedServerResponse(t *testing.T) {
	path := os.Getenv("SURFSHARK_CAPTURE")
	if path == "" {
		t.Skip("optional real server response fixture")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Hostname     string
		Certificates []string
		Nonce, Body  string
		Headers      map[string]string
	}
	if err = json.Unmarshal(data, &capture); err != nil {
		t.Fatal(err)
	}
	response := &http.Response{Header: make(http.Header), TLS: &tls.ConnectionState{}}
	for key, value := range capture.Headers {
		response.Header.Set(key, value)
	}
	for _, encoded := range capture.Certificates {
		block, _ := pem.Decode([]byte(encoded))
		if block == nil {
			t.Fatal("invalid certificate fixture")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		response.TLS.PeerCertificates = append(response.TLS.PeerCertificates, cert)
	}
	block, _ := pem.Decode(rootPEM)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := pqs64.DecodeString(capture.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	body, err := b64.DecodeString(capture.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyResponse(root, capture.Hostname, nonce, body, response); err != nil {
		t.Fatal(err)
	}
	body[0] ^= 1
	if verifyResponse(root, capture.Hostname, nonce, body, response) == nil {
		t.Fatal("accepted modified real response")
	}
	body[0] ^= 1
	nonce[0] ^= 1
	if verifyResponse(root, capture.Hostname, nonce, body, response) == nil {
		t.Fatal("accepted real response with another nonce")
	}
}

func TestMalformedMessages(t *testing.T) {
	b := message(2, []byte{0, 0})
	for _, bad := range [][]byte{nil, b[:36], append(bytes.Clone(b), 0), message(1, []byte{0, 0})} {
		if _, err := payload(bad, 2); err == nil {
			t.Fatal("accepted malformed frame")
		}
	}
	b[len(b)-1] ^= 1
	if _, err := payload(b, 2); err == nil {
		t.Fatal("accepted changed checksum")
	}
	for _, bad := range [][]byte{{0, 1}, {0, 3, 1, 0, 9}, {0, 8, 1, 0, 1, 1, 1, 0, 1, 2}} {
		if _, err := keyFields(bad); err == nil {
			t.Fatal("accepted malformed key fields")
		}
	}
}

func TestNamespaceCommand(t *testing.T) {
	previous := wgNamespace
	defer func() { wgNamespace = previous }()
	wgNamespace = "ss-pq-test"
	cmd := wgCommand("show", "ss-pq-wg", "dump")
	if strings.Join(cmd.Args, " ") != "ip netns exec ss-pq-test wg show ss-pq-wg dump" {
		t.Fatal("WireGuard command did not target the requested namespace")
	}
}

// The mock records state transitions, never key material in the trace.
func mockWireGuard(t *testing.T) func() string {
	t.Helper()
	dir := t.TempDir()
	const script = `#!/bin/sh
set -eu
case "$*" in
  "set test0 peer test-peer remove")
    echo remove >> "$WG_TRACE"
    ;;
  "set test0 peer test-peer preshared-key /dev/stdin endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25")
    read -r key
    echo "$key" > "$WG_GATE"
    echo gate >> "$WG_TRACE"
    ;;
  "set test0 peer test-peer preshared-key /dev/stdin persistent-keepalive 25")
    read -r key
    test "$key" != "$(cat "$WG_GATE")"
    echo "$key" > "$WG_INSTALLED"
    echo install >> "$WG_TRACE"
    ;;
  "show test0 preshared-keys")
    echo inspect >> "$WG_TRACE"
    if [ "$WG_MODE" = changed ]; then
        printf 'test-peer\t(none)\n'
    else
        printf 'test-peer\t%s\n' "$(cat "$WG_INSTALLED")"
    fi
    ;;
  *)
    echo unexpected >> "$WG_TRACE"
    exit 1
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "wg"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("WG_TRACE", filepath.Join(dir, "trace"))
	t.Setenv("WG_GATE", filepath.Join(dir, "gate"))
	t.Setenv("WG_INSTALLED", filepath.Join(dir, "installed"))
	t.Setenv("WG_MODE", "")
	previous := wgNamespace
	wgNamespace = ""
	t.Cleanup(func() { wgNamespace = previous })
	return func() string {
		data, err := os.ReadFile(filepath.Join(dir, "trace"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(data)), " ")
	}
}

func TestPQOnlyLifecycle(t *testing.T) {
	const blocked = "remove gate"
	for _, tc := range []struct{ mode, want string }{
		{"success", blocked + " install inspect"},
		{"signed-server-error", blocked + " " + blocked},
		{"unsigned-server-error", blocked + " " + blocked},
		{"bad-signature", blocked + " " + blocked},
		{"mismatch", blocked + " " + blocked},
		{"post-install-mismatch", blocked + " install " + blocked},
		{"changed", blocked + " install inspect " + blocked},
		{"canceled", blocked},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			trace := mockWireGuard(t)
			t.Setenv("WG_MODE", tc.mode)
			e := testPeer(t, tc.mode)
			transport := e.client.Transport
			begin := time.Now()
			e.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if tc.mode == "canceled" {
					t.Fatal("sent a request after cancellation")
				}
				if r.URL.Path == "/handshake" && (trace() != blocked || time.Since(begin) < 300*time.Millisecond) {
					t.Fatal("PQ exchange started before the gated initiation and delay")
				}
				return transport.RoundTrip(r)
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.mode == "canceled" {
				cancel()
			}
			peer := []string{"test-peer", "unused", "192.0.2.1:51820", "0.0.0.0/0", "0", "0", "0", "25"}
			err := e.managePeer(ctx, "test0", peer, 0)
			if (err == nil) != (tc.mode == "success") {
				t.Fatalf("unexpected result: %v", err)
			}
			if got := trace(); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWatchRetriesOnlyAfterGating(t *testing.T) {
	trace := mockWireGuard(t)
	e := testPeer(t, "post-install-mismatch")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	transport := e.client.Transport
	attempts := 0
	e.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/handshake" {
			attempts++
			if attempts == 2 {
				if got := trace(); got != "remove gate install remove gate" {
					t.Fatalf("unexpected state before retry: %s", got)
				}
			}
		} else if attempts == 2 && strings.HasSuffix(trace(), "inspect inspect") {
			// The second session is active. Cancel during a periodic check.
			cancel()
			return nil, ctx.Err()
		}
		return transport.RoundTrip(r)
	})
	peer := []string{"test-peer", "unused", "192.0.2.1:51820", "0.0.0.0/0"}
	err := e.managePeer(ctx, "test0", peer, 10*time.Millisecond)
	if err == nil || ctx.Err() != context.Canceled || attempts != 2 {
		t.Fatalf("unexpected watch result after %d attempts: %v", attempts, err)
	}
	if got := trace(); got != "remove gate install remove gate install inspect inspect remove gate" {
		t.Fatalf("unexpected watch transitions: %s", got)
	}
}

func TestRefuseDisabledPSK(t *testing.T) {
	mockWireGuard(t)
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 32)} {
		if err := setPSK("test0", "test-peer", key); err == nil || !strings.Contains(err.Error(), "invalid WireGuard PSK") {
			t.Fatalf("expected rejected PSK, got %v", err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Explicit opt-in: the existing registered peer must be isolated and gated.
// This test changes its server PSK, but does not install/persist any secret.
func TestLiveExchange(t *testing.T) {
	path := os.Getenv("SURFSHARK_LIVE_STATE")
	if path == "" {
		t.Skip("live provider test requires explicit SURFSHARK_LIVE_STATE")
	}
	var state struct{ Namespace, Interface, Hostname, Endpoint, Peer string }
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.Namespace != "ss-pq-test" || state.Interface != "ss-pq-wg" {
		t.Fatal("expected isolated test namespace")
	}
	hostInterfaces, err := exec.Command("wg", "show", "interfaces").Output()
	if err != nil {
		t.Fatal("cannot inspect host interfaces")
	}
	if len(bytes.TrimSpace(hostInterfaces)) != 0 {
		t.Fatal("refusing registered-key reuse while a host WireGuard interface is active")
	}
	privateText, err := exec.Command("nmcli", "--show-secrets", "-g", "wireguard.private-key", "connection", "show", "surfshark_wg").Output()
	if err != nil {
		t.Fatal("saved registered private key unavailable")
	}
	defer clear(privateText)
	key, err := b64.DecodeString(strings.TrimSpace(string(privateText)))
	if err != nil {
		t.Fatal("invalid saved private key")
	}
	defer clear(key)
	private, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := b64.DecodeString(state.Peer)
	if err != nil {
		t.Fatal("invalid saved server key")
	}
	peer, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	macKey, err := private.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(macKey)
	ip, _, err := net.SplitHostPort(state.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(rootPEM)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{ServerName: state.Hostname, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 12 * time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(r)
		if err == nil && response.StatusCode != 200 {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
			response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(body))
			if readErr == nil && len(body) < 128 && bytes.IndexFunc(body, func(r rune) bool { return r < 32 && r != '\n' || r > 126 }) < 0 {
				t.Logf("server HTTP %d: %s", response.StatusCode, body)
			}
		}
		return response, err
	})}
	e := &exchange{client: client, address: net.JoinHostPort(ip, "27000"), host: state.Hostname, root: root, public: private.PublicKey().Bytes(), macKey: macKey}
	psk, err := e.handshake(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer clear(psk)
	if bytes.Equal(psk, make([]byte, 32)) {
		t.Fatal("zero PSK")
	}
	if err = e.check(context.Background(), psk); err != nil {
		t.Fatal(err)
	}
	t.Log("live Kyber768 exchange, ML-DSA-87 response authentication and server PSK confirmation succeeded; no kernel key installed")
}
