// Linux Surfshark WireGuard V2 upgrade. Protocol sources are recorded in PROTOCOL.md.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

//go:embed surfshark-root.pem
var rootPEM []byte

var b64 = base64.StdEncoding.Strict()
var pqs64 = base64.URLEncoding.Strict()
var be = binary.BigEndian
var wgNamespace string

// Header: type, SHA256(header with zero checksum || payload), payload length.
func message(kind byte, payload []byte) []byte {
	b := make([]byte, 37, 37+len(payload))
	b[0] = kind
	be.PutUint32(b[33:], uint32(len(payload)))
	b = append(b, payload...)
	h := sha256.Sum256(b)
	copy(b[1:33], h[:])
	return b
}

func payload(b []byte, kind byte) ([]byte, error) {
	if len(b) < 37 || b[0] != kind || uint64(be.Uint32(b[33:])) != uint64(len(b)-37) {
		return nil, errors.New("unexpected message type or length")
	}
	copyOf := bytes.Clone(b)
	clear(copyOf[1:33])
	h := sha256.Sum256(copyOf)
	if !hmac.Equal(h[:], b[1:33]) {
		return nil, errors.New("invalid message checksum")
	}
	return b[37:], nil
}

func field(kind byte, value []byte) []byte {
	b := []byte{kind, 0, 0}
	be.PutUint16(b[1:], uint16(len(value)))
	return append(b, value...)
}

func keyFields(b []byte) (map[byte][]byte, error) {
	if len(b) < 2 || int(be.Uint16(b)) != len(b)-2 {
		return nil, errors.New("invalid keys length")
	}
	fields := map[byte][]byte{}
	for b = b[2:]; len(b) > 0; {
		if len(b) < 3 {
			return nil, errors.New("truncated key field")
		}
		kind, n := b[0], int(be.Uint16(b[1:]))
		if kind < 1 || kind > 4 || fields[kind] != nil || n == 0 || n > len(b)-3 {
			return nil, errors.New("invalid or duplicate key field")
		}
		fields[kind], b = b[3:3+n], b[3+n:]
	}
	return fields, nil
}

// Surfshark selects the ML-DSA leaf by exact or single-label wildcard CN.
// Go verifies its chain using only ML-DSA certificates and the embedded root.
func verifyResponse(root *x509.Certificate, host string, nonce, body []byte, response *http.Response) error {
	if response.TLS == nil {
		return errors.New("missing TLS peer certificates")
	}
	digest := sha256.Sum256(append(bytes.Clone(nonce), body...))
	claimed, err := pqs64.DecodeString(response.Header.Get("PQS-Hash"))
	if err != nil || !hmac.Equal(claimed, digest[:]) {
		return errors.New("PQS hash missing or invalid")
	}
	signature, err := pqs64.DecodeString(response.Header.Get("PQS-Signature"))
	if err != nil || len(signature) != mldsa.MLDSA87SignatureSize {
		return errors.New("PQS signature missing or invalid")
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	var candidates []*x509.Certificate
	for _, cert := range response.TLS.PeerCertificates {
		key, ok := cert.PublicKey.(*mldsa.PublicKey)
		if !ok || key.Parameters() != mldsa.MLDSA87() || cert.SignatureAlgorithm != x509.MLDSA87 {
			continue
		}
		intermediates.AddCert(cert)
		candidates = append(candidates, cert)
	}
	if len(candidates) < 2 {
		return errors.New("missing ML-DSA certificate chain")
	}
	parts := strings.SplitN(host, ".", 2)
	if len(parts) != 2 {
		return errors.New("expected server hostname")
	}
	for _, cert := range candidates {
		if cert.Subject.CommonName != host && cert.Subject.CommonName != "*."+parts[1] {
			continue
		}
		chains, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil {
			continue
		}
		for _, chain := range chains {
			valid := true
			for _, c := range chain {
				key, ok := c.PublicKey.(*mldsa.PublicKey)
				valid = valid && ok && key.Parameters() == mldsa.MLDSA87() && c.SignatureAlgorithm == x509.MLDSA87
			}
			if valid && mldsa.Verify(cert.PublicKey.(*mldsa.PublicKey), digest[:], signature, nil) == nil {
				return nil
			}
		}
	}
	return errors.New("ML-DSA server authentication failed")
}

type exchange struct {
	client         *http.Client
	address, host  string
	root           *x509.Certificate
	public, macKey []byte
}

func (e *exchange) request(ctx context.Context, path string, body []byte) ([]byte, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	timestamp := make([]byte, 8)
	be.PutUint64(timestamp, uint64(time.Now().Unix()))
	mac := hmac.New(sha256.New, e.macKey)
	mac.Write(timestamp)
	mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.address+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json") // Official HTTP client's default, even for these binary bodies.
	req.Header.Set("X-Client-PubKey", b64.EncodeToString(e.public))
	req.Header.Set("X-Request-Sig", b64.EncodeToString(append(timestamp, mac.Sum(nil)...)))
	req.Header.Set("PQS-Hash", pqs64.EncodeToString(nonce))
	response, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil {
		return nil, err
	}
	if len(b) > 65536 {
		return nil, errors.New("oversized response")
	}
	if err = verifyResponse(e.root, e.host, nonce, b, response); err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		// The response signature does not cover the HTTP status. No status
		// authorizes any change to the WireGuard security policy.
		return nil, fmt.Errorf("PQ request failed with HTTP %d", response.StatusCode)
	}
	return b, nil
}

func (e *exchange) handshake(ctx context.Context) ([]byte, error) {
	curve, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	public, private, err := kyber768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, err
	}
	kemPublic, err := public.MarshalBinary()
	if err != nil {
		return nil, err
	}
	fields := append(field(1, append([]byte{1}, curve.PublicKey().Bytes()...)), field(2, append([]byte{1}, kemPublic...))...)
	fields = append(fields, field(3, e.public)...)
	keys := make([]byte, 2)
	be.PutUint16(keys, uint16(len(fields)))
	b, err := e.request(ctx, "/handshake", message(1, append(keys, fields...)))
	if err != nil {
		return nil, err
	}
	b, err = payload(b, 2)
	if err != nil {
		return nil, err
	}
	server, err := keyFields(b)
	if err != nil {
		return nil, err
	}
	if len(server[1]) != 33 || server[1][0] != 1 || len(server[4]) != kyber768.CiphertextSize {
		return nil, errors.New("server did not select X25519/Kyber768")
	}
	peer, err := ecdh.X25519().NewPublicKey(server[1][1:])
	if err != nil {
		return nil, err
	}
	dh, err := curve.ECDH(peer)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, kyber768.SharedKeySize)
	private.DecapsulateTo(secret, server[4])
	kdf := sha3.NewSHAKE256()
	kdf.Write(dh)
	kdf.Write(secret)
	psk := make([]byte, 32)
	_, err = io.ReadFull(kdf, psk)
	clear(dh)
	clear(secret)
	return psk, err
}

func (e *exchange) check(ctx context.Context, psk []byte) error {
	h := sha256.Sum256(psk)
	b := append([]byte{32}, h[:]...)
	b = append(b, 32)
	b = append(b, e.public...)
	b, err := e.request(ctx, "/check", message(5, b))
	if err != nil {
		return err
	}
	b, err = payload(b, 6)
	if err != nil {
		return err
	}
	if len(b) != 1 || b[0] > 1 {
		return errors.New("invalid PSK confirmation response")
	}
	if b[0] == 0 {
		return errors.New("server did not confirm the negotiated PSK")
	}
	return nil
}

// Only wg runs in the target namespace; control HTTPS uses the current underlay.
func wgCommand(args ...string) *exec.Cmd {
	if wgNamespace != "" {
		return exec.Command("ip", append([]string{"netns", "exec", wgNamespace, "wg"}, args...)...)
	}
	return exec.Command("wg", args...)
}

func wg(args ...string) ([]byte, error) {
	cmd := wgCommand(args...)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("wg command failed: %w", err)
	}
	return bytes.TrimSpace(b), nil
}

// WireGuard treats an all-zero PSK as a request to disable the PSK.
func setPSK(iface, peer string, psk []byte, options ...string) error {
	if len(psk) != 32 || hmac.Equal(psk, make([]byte, 32)) {
		return errors.New("refusing empty or invalid WireGuard PSK")
	}
	args := []string{"set", iface, "peer", peer, "preshared-key", "/dev/stdin"}
	cmd := wgCommand(append(args, options...)...)
	cmd.Stdin = strings.NewReader(b64.EncodeToString(psk) + "\n")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("install PSK: %w", err)
	}
	return nil
}

// Server confirmation alone cannot detect an externally changed kernel key.
func checkInstalled(iface, peer string, psk []byte) error {
	keys, err := wg("show", iface, "preshared-keys")
	if err != nil {
		return err
	}
	defer clear(keys)
	want := b64.AppendEncode(nil, psk)
	defer clear(want)
	for line := range bytes.SplitSeq(keys, []byte("\n")) {
		fields := bytes.Fields(line)
		if len(fields) == 2 && string(fields[0]) == peer && hmac.Equal(fields[1], want) {
			return nil
		}
	}
	return errors.New("WireGuard peer missing or installed PSK changed")
}

// Recreate the peer to discard transport sessions established with an older PSK.
// A PSK update alone does not immediately invalidate those sessions.
func gatePeer(iface string, peer []string, gate []byte) error {
	if _, err := wg("set", iface, "peer", peer[0], "remove"); err != nil {
		return err
	}
	return setPSK(iface, peer[0], gate, "endpoint", peer[2],
		"allowed-ips", peer[3], "persistent-keepalive", "25")
}

func run() error {
	iface := flag.String("wg-interface", "", "existing kernel WireGuard interface")
	flag.StringVar(&wgNamespace, "netns", "", "namespace containing WireGuard; control HTTPS stays in the current namespace")
	host := flag.String("server-name", "", "Surfshark server hostname (or read Endpoint from /etc/wireguard/INTERFACE.conf)")
	watch := flag.Bool("watch", false, "keep checking the PSK and renew every five minutes; stay in foreground")
	flag.Parse()
	if strings.HasPrefix(wgNamespace, "-") || strings.ContainsAny(wgNamespace, "/\\\x00\n") {
		return errors.New("invalid network namespace name")
	}
	if *iface == "" || len(*iface) > 15 || strings.ContainsAny(*iface, "/\x00\n") {
		return errors.New("provide --wg-interface")
	}
	if *host == "" {
		config, _ := os.ReadFile("/etc/wireguard/" + *iface + ".conf")
		for line := range strings.SplitSeq(string(config), "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok && strings.EqualFold(strings.TrimSpace(key), "Endpoint") {
				*host, _, _ = net.SplitHostPort(strings.TrimSpace(strings.SplitN(value, "#", 2)[0]))
			}
		}
	}
	if net.ParseIP(*host) != nil || !strings.HasSuffix(*host, ".surfshark.com") {
		return errors.New("provide --server-name with the Surfshark server hostname")
	}
	dump, err := wg("show", *iface, "dump")
	if err != nil {
		return err
	}
	lines := strings.Split(string(dump), "\n")
	device := strings.Fields(lines[0])
	if len(device) != 4 {
		return errors.New("invalid WireGuard device state")
	}
	var peer []string
	for _, line := range lines[1:] {
		p := strings.Fields(line)
		if len(p) == 8 && (strings.Contains(p[3], "0.0.0.0/0") || strings.Contains(p[3], "::/0") || len(lines) == 2) {
			if peer != nil {
				return errors.New("ambiguous WireGuard peer selection")
			}
			peer = p
		}
	}
	if peer == nil {
		return errors.New("no WireGuard peer")
	}
	if peer[3] == "(none)" {
		return errors.New("peer has no AllowedIPs, restore the gated configuration before upgrading")
	}
	decode := func(s string) ([]byte, error) {
		b, er := b64.DecodeString(s)
		if er == nil && len(b) != 32 {
			er = errors.New("key must be 32 bytes")
		}
		return b, er
	}
	privateBytes, err := decode(device[0])
	if err != nil {
		return err
	}
	defer clear(privateBytes)
	private, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		return err
	}
	serverBytes, err := decode(peer[0])
	if err != nil {
		return err
	}
	server, err := ecdh.X25519().NewPublicKey(serverBytes)
	if err != nil {
		return err
	}
	macKey, err := private.ECDH(server)
	if err != nil {
		return err
	}
	defer clear(macKey)
	ip, _, err := net.SplitHostPort(peer[2])
	if err != nil {
		return err
	}
	mark := 0
	if device[3] != "off" {
		n, er := strconv.ParseUint(device[3], 0, 32)
		if er != nil {
			return er
		}
		mark = int(n)
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		if mark == 0 {
			return nil
		}
		var socketErr error
		err := raw.Control(func(fd uintptr) {
			socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		})
		if err != nil {
			return err
		}
		return socketErr
	}}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{
		ServerName: *host, MinVersion: tls.VersionTLS13,
		InsecureSkipVerify: true, // Every response MUST pass the independent ML-DSA checks above.
	}}
	defer transport.CloseIdleConnections()
	block, _ := pem.Decode(rootPEM)
	if block == nil {
		return errors.New("missing embedded root")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	e := &exchange{client: &http.Client{Transport: transport, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect forbidden") }}, address: net.JoinHostPort(ip, "27000"), host: *host, root: root, public: private.PublicKey().Bytes(), macKey: macKey}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var interval time.Duration
	if *watch {
		interval = 20 * time.Second
	}
	return e.managePeer(ctx, *iface, peer, interval)
}

func (e *exchange) managePeer(ctx context.Context, iface string, peer []string, interval time.Duration) error {
	gate := make([]byte, 32)
	defer clear(gate)
	if _, err := rand.Read(gate); err != nil {
		return err
	}
	if err := gatePeer(iface, peer, gate); err != nil {
		return err
	}
	// Give the server time to process the keepalive-triggered initiation.
	// The unshared PSK prevents that handshake from establishing a session.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(300 * time.Millisecond):
	}

	for {
		err := e.session(ctx, iface, peer[0], interval)
		if err == nil {
			return nil // Successful one-shot installation.
		}
		if gateErr := gatePeer(iface, peer, gate); gateErr != nil {
			return errors.Join(err, fmt.Errorf("cannot block WireGuard peer: %w", gateErr))
		}
		if interval == 0 || ctx.Err() != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "WireGuard peer blocked, retrying PQ setup in %s: %v\n", interval, err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

// Any failure ends this session. Only managePeer may retry, after re-gating.
func (e *exchange) session(ctx context.Context, iface, peer string, interval time.Duration) error {
	var psk []byte
	defer func() { clear(psk) }()
	var last time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Since(last) >= 5*time.Minute {
			clear(psk)
			var err error
			psk, err = e.handshake(ctx)
			if err != nil {
				return err
			}
			if err := e.check(ctx, psk); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := setPSK(iface, peer, psk, "persistent-keepalive", "25"); err != nil {
				return err
			}
			last = time.Now()
		}
		if err := e.check(ctx, psk); err != nil {
			return err
		}
		if err := checkInstalled(iface, peer, psk); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Kyber768 + ML-DSA-87 upgrade confirmed")
		if interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		if err := checkInstalled(iface, peer, psk); err != nil {
			return err
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
