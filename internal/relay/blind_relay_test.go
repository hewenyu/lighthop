package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/ticket"
	"github.com/hewenyu/lighthop/internal/wire"
	"github.com/hewenyu/lighthop/internal/ws"
)

func generateSelfSignedCertFiles(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}

func makeBindInit(tag [16]byte, mode, role byte, nonce [16]byte) []byte {
	payload := make([]byte, BindInitPayloadMin)
	payload[0] = mode
	payload[1] = role
	copy(payload[2:18], nonce[:])
	f, err := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeBindInit, SessionTag: tag}, Payload: payload})
	if err != nil {
		panic(err)
	}
	return f
}

func makeBindProof(tag [16]byte, mode, role byte, nonce [16]byte, tsSec uint32, cookie []byte, secret [16]byte, tok string) []byte {
	payload := make([]byte, BindProofPublicLen)
	payload[0] = mode
	payload[1] = role
	copy(payload[2:18], nonce[:])
	binary.BigEndian.PutUint32(payload[18:22], tsSec)
	copy(payload[22:54], cookie)
	copy(payload[54:70], secret[:])
	if mode == BindModePrivate {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(tok)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, []byte(tok)...)
	}
	f, err := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeBindProof, SessionTag: tag}, Payload: payload})
	if err != nil {
		panic(err)
	}
	return f
}

func udpReadFrame(t *testing.T, conn *net.UDPConn, timeout time.Duration) (wire.Frame, bool) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var buf [2048]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return wire.Frame{}, false
		}
		t.Fatalf("udp read: %v", err)
	}
	f, err := wire.DecodeFrame(buf[:n])
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	return f, true
}

func bindUDP(t *testing.T, conn *net.UDPConn, tag [16]byte, mode, role byte, secret [16]byte, tok string) byte {
	t.Helper()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	initFrame := makeBindInit(tag, mode, role, nonce)
	if _, err := conn.Write(initFrame); err != nil {
		t.Fatalf("write BindInit: %v", err)
	}
	cookieFrame, ok := udpReadFrame(t, conn, 2*time.Second)
	if !ok || cookieFrame.Header.Type != wire.TypeBindCookie {
		t.Fatalf("expected BindCookie, got ok=%v frame=%+v", ok, cookieFrame.Header)
	}
	if len(initFrame) <= wire.HeaderBytes+len(cookieFrame.Payload) {
		t.Fatalf("amplification violation: req=%d resp=%d", len(initFrame), wire.HeaderBytes+len(cookieFrame.Payload))
	}
	tsSec := binary.BigEndian.Uint32(cookieFrame.Payload[18:22])
	cookie := cookieFrame.Payload[22:54]
	proof := makeBindProof(tag, mode, role, nonce, tsSec, cookie, secret, tok)
	if _, err := conn.Write(proof); err != nil {
		t.Fatalf("write BindProof: %v", err)
	}
	ack, ok := udpReadFrame(t, conn, 2*time.Second)
	if !ok || ack.Header.Type != wire.TypeBindAck {
		t.Fatalf("expected BindAck, got ok=%v frame=%+v", ok, ack.Header)
	}
	return ack.Payload[0]
}

func TestBlindRelayPublicUDPZeroAmplificationAndSTUN(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PublicMode = true
	cfg.PrivateMode = false
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	defer srv.Close()

	udpAddr, _ := net.ResolveUDPAddr("udp", srv.UDPAddr())
	c1, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	// STUN probe returns XOR-MAPPED-ADDRESS.
	stunReq := make([]byte, 20)
	binary.BigEndian.PutUint16(stunReq[0:2], 0x0001)
	binary.BigEndian.PutUint32(stunReq[4:8], stunMagicCookie)
	_, _ = rand.Read(stunReq[8:20])
	if _, err := c1.Write(stunReq); err != nil {
		t.Fatalf("write stun: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var stunBuf [512]byte
	n, err := c1.Read(stunBuf[:])
	if err != nil || n < 32 {
		t.Fatalf("read stun resp n=%d err=%v", n, err)
	}
	if binary.BigEndian.Uint16(stunBuf[0:2]) != stunTypeBindingSuccess || binary.BigEndian.Uint16(stunBuf[20:22]) != stunAttrXorMappedAddr {
		t.Fatalf("unexpected stun resp header")
	}

	// Negative: tiny BindInit (<128B) and unbound data produce 0 response bytes and 0 session table growth.
	var tag [16]byte
	_, _ = rand.Read(tag[:])
	shortInit, _ := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeBindInit, SessionTag: tag}, Payload: make([]byte, 32)})
	_, _ = c1.Write(shortInit)
	if _, ok := udpReadFrame(t, c1, 100*time.Millisecond); ok {
		t.Fatal("short BindInit must be dropped silently")
	}
	if srv.Stats().ActiveSessions != 0 {
		t.Fatalf("expected 0 active sessions after short BindInit, got %d", srv.Stats().ActiveSessions)
	}
	unauthData, _ := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeE2eeData, SessionTag: tag, KeyID: 1, TxSeq: 1}, Payload: bytes.Repeat([]byte{0xAA}, 32)})
	_, _ = c1.Write(unauthData)
	if srv.Stats().ActiveSessions != 0 {
		t.Fatalf("expected 0 active sessions after unbound data, got %d", srv.Stats().ActiveSessions)
	}

	// Positive: cookie handshake -> blind forwarding.
	var s1, s2 [16]byte
	_, _ = rand.Read(s1[:])
	_, _ = rand.Read(s2[:])
	if st := bindUDP(t, c1, tag, BindModePublic, RoleController, s1, ""); st != AckOK {
		t.Fatalf("c1 bind status=%d", st)
	}
	if st := bindUDP(t, c2, tag, BindModePublic, RoleHost, s2, ""); st != AckOK {
		t.Fatalf("c2 bind status=%d", st)
	}

	cipher := bytes.Repeat([]byte{0x5E}, 120)
	f, _ := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeE2eeData, SessionTag: tag, KeyID: 1, TxSeq: 1}, Payload: cipher})
	if _, err := c1.Write(f); err != nil {
		t.Fatalf("send data: %v", err)
	}
	got, ok := udpReadFrame(t, c2, 2*time.Second)
	if !ok || !bytes.Equal(got.Payload, cipher) {
		t.Fatalf("blind forward mismatch ok=%v", ok)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for srv.Stats().ForwardedBusinessBytes != uint64(len(f)) && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if srv.Stats().ForwardedBusinessBytes != uint64(len(f)) {
		t.Fatalf("forwarded bytes=%d, want %d", srv.Stats().ForwardedBusinessBytes, len(f))
	}
}

func TestBlindRelayPrivateTicketRejectionsAndWSSSlowReader(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	certFile, keyFile, pool := generateSelfSignedCertFiles(t)

	cfg := DefaultConfig()
	cfg.RelayID = "relay-priv-1"
	cfg.PublicMode = false
	cfg.PrivateMode = true
	cfg.TicketVerifyPubKeyHex = hex.EncodeToString(pub)
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.SessionMaxBps = 500_000

	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	udpAddr, _ := net.ResolveUDPAddr("udp", srv.UDPAddr())
	c1, _ := net.DialUDP("udp", nil, udpAddr)
	defer c1.Close()

	var tag [16]byte
	_, _ = rand.Read(tag[:])
	sessHex := hex.EncodeToString(tag[:])
	now := time.Now().UTC()
	var s1, s2 [16]byte
	_, _ = rand.Read(s1[:])
	_, _ = rand.Read(s2[:])

	makeTok := func(relayID, role string, exp time.Time, signer ed25519.PrivateKey) string {
		tok, err := ticket.Sign(signer, ticket.Claims{
			V:            ticket.Version1,
			RelayID:      relayID,
			SessionIDHex: sessHex,
			Role:         role,
			UserHash:     strings.Repeat("a", 32),
			ExpMs:        exp.UnixMilli(),
			MaxBps:       500_000,
		})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return tok
	}

	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	// Expired, wrong signature, wrong relay_id all rejected.
	if st := bindUDP(t, c1, tag, BindModePrivate, RoleController, s1, makeTok("relay-priv-1", ticket.RoleController, now.Add(-time.Minute), priv)); st != AckBadTicket {
		t.Fatalf("expired ticket status=%d, want AckBadTicket", st)
	}
	if st := bindUDP(t, c1, tag, BindModePrivate, RoleController, s1, makeTok("relay-priv-1", ticket.RoleController, now.Add(time.Minute), otherPriv)); st != AckBadTicket {
		t.Fatalf("bad sig ticket status=%d, want AckBadTicket", st)
	}
	if st := bindUDP(t, c1, tag, BindModePrivate, RoleController, s1, makeTok("other-relay", ticket.RoleController, now.Add(time.Minute), priv)); st != AckBadTicket {
		t.Fatalf("wrong relay_id ticket status=%d, want AckBadTicket", st)
	}

	// Valid controller binds; second controller with different slot_secret rejected (AckRoleTaken).
	goodCtrlTok := makeTok("relay-priv-1", ticket.RoleController, now.Add(time.Minute), priv)
	goodHostTok := makeTok("relay-priv-1", ticket.RoleHost, now.Add(time.Minute), priv)
	if st := bindUDP(t, c1, tag, BindModePrivate, RoleController, s1, goodCtrlTok); st != AckOK {
		t.Fatalf("valid ctrl bind status=%d", st)
	}
	cDup, _ := net.DialUDP("udp", nil, udpAddr)
	defer cDup.Close()
	if st := bindUDP(t, cDup, tag, BindModePrivate, RoleController, s2, goodCtrlTok); st != AckRoleTaken {
		t.Fatalf("duplicate role status=%d, want AckRoleTaken", st)
	}

	// TLS WSS fallback + slow-reader isolation test.
	wssURL := "wss://" + srv.WSSAddr() + "/relay/v1/ws"
	tlsCfg := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
	wCtrl, _, err := ws.Dial(ctx, wssURL, http.Header{}, tlsCfg, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wss ctrl: %v", err)
	}
	defer wCtrl.Close()
	wHost, _, err := ws.Dial(ctx, wssURL, http.Header{}, tlsCfg, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wss host: %v", err)
	}
	defer wHost.Close()

	var wssTag [16]byte
	_, _ = rand.Read(wssTag[:])
	wssHex := hex.EncodeToString(wssTag[:])
	wCtrlTok, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-priv-1", SessionIDHex: wssHex, Role: ticket.RoleController, UserHash: strings.Repeat("b", 32), ExpMs: now.Add(time.Minute).UnixMilli(), MaxBps: 500_000})
	wHostTok, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-priv-1", SessionIDHex: wssHex, Role: ticket.RoleHost, UserHash: strings.Repeat("b", 32), ExpMs: now.Add(time.Minute).UnixMilli(), MaxBps: 500_000})
	var zeroNonce [16]byte
	zeroCookie := make([]byte, 32)
	if err := wCtrl.WriteMessage(ws.OpcodeBinary, makeBindProof(wssTag, BindModePrivate, RoleController, zeroNonce, 0, zeroCookie, s1, wCtrlTok)); err != nil {
		t.Fatalf("wss ctrl proof: %v", err)
	}
	if _, ack, err := wCtrl.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckOK {
		t.Fatalf("wss ctrl ack err=%v", err)
	}
	if err := wHost.WriteMessage(ws.OpcodeBinary, makeBindProof(wssTag, BindModePrivate, RoleHost, zeroNonce, 0, zeroCookie, s2, wHostTok)); err != nil {
		t.Fatalf("wss host proof: %v", err)
	}
	if _, ack, err := wHost.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckOK {
		t.Fatalf("wss host ack err=%v", err)
	}

	// Flood towards wHost without reading; wCtrl must NEVER block.
	frame, _ := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeE2eeData, SessionTag: wssTag, KeyID: 1, TxSeq: 1}, Payload: bytes.Repeat([]byte{0x77}, 1000)})
	doneSend := make(chan struct{})
	go func() {
		defer close(doneSend)
		for i := 0; i < 400; i++ {
			_ = wCtrl.WriteMessage(ws.OpcodeBinary, frame)
		}
	}()
	select {
	case <-doneSend:
	case <-time.After(3 * time.Second):
		t.Fatal("sender blocked by slow WSS reader")
	}

	_ = goodHostTok
}

func TestBlindRelayWSSDisconnectDoesNotPanicOnSurvivingUDPPeer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RelayID = "relay-nil-ep"
	cfg.PublicMode = true
	cfg.PrivateMode = false
	cfg.ListenAddr = "127.0.0.1:9443"
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	wssURL := "ws://" + srv.WSSAddr() + "/relay/v1/ws"
	wCtrl, _, err := ws.Dial(ctx, wssURL, http.Header{}, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wss ctrl: %v", err)
	}
	udpAddr, err := net.ResolveUDPAddr("udp", srv.UDPAddr())
	if err != nil {
		t.Fatalf("resolve udp: %v", err)
	}
	cHost, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		t.Fatalf("dial udp host: %v", err)
	}
	defer cHost.Close()

	var tag, s1, s2 [16]byte
	_, _ = rand.Read(tag[:])
	_, _ = rand.Read(s1[:])
	_, _ = rand.Read(s2[:])
	var zeroNonce [16]byte
	zeroCookie := make([]byte, 32)
	if err := wCtrl.WriteMessage(ws.OpcodeBinary, makeBindProof(tag, BindModePublic, RoleController, zeroNonce, 0, zeroCookie, s1, "")); err != nil {
		t.Fatalf("wss ctrl proof: %v", err)
	}
	if _, ack, err := wCtrl.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckOK {
		t.Fatalf("wss ctrl ack err=%v", err)
	}
	if st := bindUDP(t, cHost, tag, BindModePublic, RoleHost, s2, ""); st != AckOK {
		t.Fatalf("udp host bind status=%d", st)
	}

	_ = wCtrl.Close()
	time.Sleep(50 * time.Millisecond)

	cipher := bytes.Repeat([]byte{0x7A}, 48)
	f, _ := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeE2eeData, SessionTag: tag, KeyID: 1, TxSeq: 1}, Payload: cipher})
	if _, err := cHost.Write(f); err != nil {
		t.Fatalf("send data: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = srv.Stats()
}

func TestAllowNRateLimiterDropsExcessWithoutBlocking(t *testing.T) {
	start := time.Now()
	tb := NewTokenBucket(100_000, 10_000, start) // 100 KB/s, 10 KB burst
	allowed := 0
	dropped := 0
	for i := 0; i < 200; i++ {
		now := start.Add(time.Duration(i) * 5 * time.Millisecond) // 1s total, attempting 200 KB (2x rate)
		if tb.AllowN(now, 1000) {
			allowed++
		} else {
			dropped++
		}
	}
	if dropped == 0 || allowed > 115 {
		t.Fatalf("rate limiter failed: allowed=%d dropped=%d", allowed, dropped)
	}
}

func TestRelaySlotIsolationModeMismatchRebindAndOrigin(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	baseNow := time.Unix(1_700_000_000, 0).UTC()
	var clockUnix atomic.Int64
	clockUnix.Store(baseNow.Unix())
	cfg := DefaultConfig()
	cfg.RelayID = "relay-iso"
	cfg.PublicMode = true
	cfg.PrivateMode = true
	cfg.TicketVerifyPubKeyHex = hex.EncodeToString(pub)
	srv, err := NewRelayServer(cfg, WithClock(func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }), WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	// WSS Origin rejection.
	badOrigin := http.Header{}
	badOrigin.Set("Origin", "https://evil.example")
	if _, resp, err := ws.Dial(ctx, "ws://"+srv.WSSAddr()+"/relay/v1/ws", badOrigin, nil, wire.MaxFrameBytes); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected WSS 403 for Origin header, resp=%v err=%v", resp, err)
	}

	udpAddr, _ := net.ResolveUDPAddr("udp", srv.UDPAddr())
	cCtrl, _ := net.DialUDP("udp", nil, udpAddr)
	defer cCtrl.Close()
	cOther, _ := net.DialUDP("udp", nil, udpAddr)
	defer cOther.Close()

	var tag, sCtrl, sHost [16]byte
	_, _ = rand.Read(tag[:])
	_, _ = rand.Read(sCtrl[:])
	_, _ = rand.Read(sHost[:])
	sessHex := hex.EncodeToString(tag[:])

	tokUserA, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-iso", SessionIDHex: sessHex, Role: ticket.RoleController, UserHash: strings.Repeat("a", 32), ExpMs: baseNow.Add(time.Minute).UnixMilli()})
	tokUserB, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-iso", SessionIDHex: sessHex, Role: ticket.RoleHost, UserHash: strings.Repeat("b", 32), ExpMs: baseNow.Add(time.Minute).UnixMilli()})

	if st := bindUDP(t, cCtrl, tag, BindModePrivate, RoleController, sCtrl, tokUserA); st != AckOK {
		t.Fatalf("userA bind status=%d", st)
	}
	// Cross-user private hijack must return AckRoleTaken.
	if st := bindUDP(t, cOther, tag, BindModePrivate, RoleHost, sHost, tokUserB); st != AckRoleTaken {
		t.Fatalf("cross-user hijack status=%d, want AckRoleTaken", st)
	}
	// Public bind on a private session must return AckModeDisabled.
	if st := bindUDP(t, cOther, tag, BindModePublic, RoleHost, sHost, ""); st != AckModeDisabled {
		t.Fatalf("mode mismatch status=%d, want AckModeDisabled", st)
	}

	// NAT rebind from a new UDP socket using matching slot_secret after ticket expired must succeed.
	clockUnix.Store(baseNow.Add(5 * time.Minute).Unix())
	cCtrlRebind, _ := net.DialUDP("udp", nil, udpAddr)
	defer cCtrlRebind.Close()
	if st := bindUDP(t, cCtrlRebind, tag, BindModePrivate, RoleController, sCtrl, tokUserA); st != AckOK {
		t.Fatalf("NAT rebind after ticket expiry status=%d, want AckOK", st)
	}
}

func TestIPLimiterIPv6Prefix64AndActiveOverflowGuard(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	l := NewIPLimiter(1, 2, 16) // 1 entry/shard, burst 2

	a1 := netip.MustParseAddr("2001:db8:1:2::1")
	a2 := netip.MustParseAddr("2001:db8:1:2::9999")
	if !l.Allow(a1, now) || !l.Allow(a2, now) {
		t.Fatal("first two requests in /64 burst should pass")
	}
	if l.Allow(a2, now) {
		t.Fatal("third request in same IPv6 /64 should be rate limited")
	}

	// Distinct /64 prefixes colliding on the same shard must hit overflow bucket instead of resetting active entries.
	lSmall := NewIPLimiter(1, 1, 16)
	allowed := 0
	for i := 0; i < 64; i++ {
		addr := netip.AddrFrom4([4]byte{10, 0, byte(i / 16), byte(i % 16)})
		if lSmall.Allow(addr, now) {
			allowed++
		}
	}
	// At most 16 shard primary slots + 16 shard overflow slots (burst=1 each) = 32.
	if allowed > 32 {
		t.Fatalf("overflow eviction bypass allowed %d > 32 requests", allowed)
	}
}

func makeSignedBindProof(
	tag [16]byte,
	mode, role byte,
	nonce [16]byte,
	tsSec uint32,
	cookie []byte,
	priv ed25519.PrivateKey,
	tok string,
) ([16]byte, []byte) {
	pub := priv.Public().(ed25519.PublicKey)
	h := sha256.New()
	h.Write([]byte("lh-slot-pk-v1\x00"))
	h.Write(pub)
	var secret [16]byte
	copy(secret[:], h.Sum(nil)[:16])

	payload := make([]byte, BindProofPublicLen)
	payload[0] = mode
	payload[1] = role
	copy(payload[2:18], nonce[:])
	binary.BigEndian.PutUint32(payload[18:22], tsSec)
	copy(payload[22:54], cookie)
	copy(payload[54:70], secret[:])

	var sigInput bytes.Buffer
	sigInput.WriteString("lh-bind-proof-v1\x00")
	sigInput.Write(tag[:])
	sigInput.Write(payload[:BindProofPublicLen])
	sig := ed25519.Sign(priv, sigInput.Bytes())

	if mode == BindModePrivate {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(tok)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, []byte(tok)...)
	}
	payload = append(payload, pub...)
	payload = append(payload, sig...)

	f, err := wire.EncodeFrame(wire.Frame{Header: wire.Header{Type: wire.TypeBindProof, SessionTag: tag}, Payload: payload})
	if err != nil {
		panic(err)
	}
	return secret, f
}

func bindUDPSigned(t *testing.T, conn *net.UDPConn, tag [16]byte, mode, role byte, priv ed25519.PrivateKey, tok string) (byte, []byte) {
	t.Helper()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	initFrame := makeBindInit(tag, mode, role, nonce)
	if _, err := conn.Write(initFrame); err != nil {
		t.Fatalf("write BindInit: %v", err)
	}
	cookieFrame, ok := udpReadFrame(t, conn, 2*time.Second)
	if !ok || cookieFrame.Header.Type != wire.TypeBindCookie {
		t.Fatalf("expected BindCookie, got ok=%v frame=%+v", ok, cookieFrame.Header)
	}
	tsSec := binary.BigEndian.Uint32(cookieFrame.Payload[18:22])
	cookie := cookieFrame.Payload[22:54]
	_, proof := makeSignedBindProof(tag, mode, role, nonce, tsSec, cookie, priv, tok)
	if _, err := conn.Write(proof); err != nil {
		t.Fatalf("write signed BindProof: %v", err)
	}
	ack, ok := udpReadFrame(t, conn, 2*time.Second)
	if !ok || ack.Header.Type != wire.TypeBindAck {
		t.Fatalf("expected BindAck, got ok=%v frame=%+v", ok, ack.Header)
	}
	return ack.Payload[0], proof
}

func TestBlindRelayWSSConnectionCapAndMalformedDisconnect(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PublicMode = true
	cfg.PrivateMode = false
	cfg.MaxSessions = 2
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	wssURL := "ws://" + srv.WSSAddr() + "/relay/v1/ws"
	// Malformed Wire v1 frame must disconnect immediately.
	badConn, _, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial badConn: %v", err)
	}
	defer badConn.Close()
	if err := badConn.WriteMessage(ws.OpcodeBinary, []byte("not-wire-v1")); err != nil {
		t.Fatalf("write malformed: %v", err)
	}
	_ = badConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, _, err := badConn.ReadMessage(); err == nil {
		t.Fatal("expected disconnect after malformed Wire v1 frame")
	}

	// Hard cap maxWSSConns = max(128, 2*cfg.MaxSessions).
	conns := make([]*ws.Conn, 0, 128)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := 0; i < 128; i++ {
		c, _, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes)
		if err != nil {
			t.Fatalf("dial conn %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	if c, resp, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes); err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("expected HTTP 503 on 129th WSS conn, resp=%v err=%v", resp, err)
	}
}

func TestBlindRelayWSSInitialBindTimeout(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PublicMode = true
	cfg.PrivateMode = false
	cfg.IdleTimeoutMs = 60000
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	c, _, err := ws.Dial(ctx, "ws://"+srv.WSSAddr()+"/relay/v1/ws", nil, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	start := time.Now()
	var tag, nonce [16]byte
	_, _ = rand.Read(tag[:])
	_, _ = rand.Read(nonce[:])
	// Send repeated BindInit frames; they must not reset the 5s initial BindProof deadline.
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		initFrame := makeBindInit(tag, BindModePublic, RoleController, nonce)
		for i := 0; i < 4; i++ {
			select {
			case <-ticker.C:
				_ = c.WriteMessage(ws.OpcodeBinary, initFrame)
			case <-ctx.Done():
				return
			}
		}
	}()

	_ = c.SetReadDeadline(time.Now().Add(7 * time.Second))
	for {
		_, msg, err := c.ReadMessage()
		if err != nil {
			break
		}
		if len(msg) > 3 && wire.MessageType(msg[3]) == wire.TypeBindCookie {
			continue
		}
		t.Fatalf("unexpected frame: %x", msg)
	}
	elapsed := time.Since(start)
	if elapsed < 4*time.Second || elapsed > 6800*time.Millisecond {
		t.Fatalf("unbound WSS closed after %v, want ~5s", elapsed)
	}
}

func TestBlindRelaySlotSecretRejectsZeroAndEd25519SlotProof(t *testing.T) {
	ticketPub, ticketPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey ticket: %v", err)
	}
	baseNow := time.Unix(1_700_000_000, 0).UTC()
	var clockUnix atomic.Int64
	clockUnix.Store(baseNow.Unix())

	cfg := DefaultConfig()
	cfg.RelayID = "relay-proof"
	cfg.PublicMode = true
	cfg.PrivateMode = true
	cfg.TicketVerifyPubKeyHex = hex.EncodeToString(ticketPub)
	srv, err := NewRelayServer(cfg, WithClock(func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }), WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	udpAddr, _ := net.ResolveUDPAddr("udp", srv.UDPAddr())
	c1, _ := net.DialUDP("udp", nil, udpAddr)
	defer c1.Close()
	c2, _ := net.DialUDP("udp", nil, udpAddr)
	defer c2.Close()

	var zeroSecret, pubTag, privTag [16]byte
	_, _ = rand.Read(pubTag[:])
	_, _ = rand.Read(privTag[:])

	// All-zero slot_secret must be rejected in both public and private modes.
	if st := bindUDP(t, c1, pubTag, BindModePublic, RoleController, zeroSecret, ""); st == AckOK {
		t.Fatal("public all-zero slot_secret must be rejected")
	}
	privTok, _ := ticket.Sign(ticketPriv, ticket.Claims{V: 1, RelayID: "relay-proof", SessionIDHex: hex.EncodeToString(privTag[:]), Role: ticket.RoleController, UserHash: strings.Repeat("a", 32), ExpMs: baseNow.Add(time.Minute).UnixMilli()})
	if st := bindUDP(t, c1, privTag, BindModePrivate, RoleController, zeroSecret, privTok); st == AckOK {
		t.Fatal("private all-zero slot_secret must be rejected")
	}

	// Public mode 166B Ed25519 slot proof bind.
	_, slotPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey slot: %v", err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey wrong: %v", err)
	}
	slotSecret := func(priv ed25519.PrivateKey) [16]byte {
		h := sha256.New()
		h.Write([]byte("lh-slot-pk-v1\x00"))
		h.Write(priv.Public().(ed25519.PublicKey))
		var out [16]byte
		copy(out[:], h.Sum(nil)[:16])
		return out
	}(slotPriv)

	// Invalid signature must be rejected before binding.
	var badNonce [16]byte
	_, _ = rand.Read(badNonce[:])
	_, _ = c1.Write(makeBindInit(pubTag, BindModePublic, RoleController, badNonce))
	ck, ok := udpReadFrame(t, c1, 2*time.Second)
	if !ok {
		t.Fatal("missing cookie")
	}
	_, badFrame := makeSignedBindProof(pubTag, BindModePublic, RoleController, badNonce, binary.BigEndian.Uint32(ck.Payload[18:22]), ck.Payload[22:54], slotPriv, "")
	badFrame[len(badFrame)-1] ^= 0xFF
	_, _ = c1.Write(badFrame)
	if ack, ok := udpReadFrame(t, c1, 2*time.Second); !ok || ack.Payload[0] == AckOK {
		t.Fatalf("corrupted slot_sig must be rejected, ok=%v ack=%+v", ok, ack)
	}

	st, capturedUDPProof := bindUDPSigned(t, c1, pubTag, BindModePublic, RoleController, slotPriv, "")
	if st != AckOK {
		t.Fatalf("signed public bind status=%d", st)
	}

	// Legacy 70B UDP rebind with matching slot_secret must be rejected once pubkey is pinned.
	if st := bindUDP(t, c2, pubTag, BindModePublic, RoleController, slotSecret, ""); st != AckRoleTaken {
		t.Fatalf("legacy UDP rebind over pinned slot status=%d, want AckRoleTaken", st)
	}

	// Different Ed25519 key must be rejected.
	if st, _ := bindUDPSigned(t, c2, pubTag, BindModePublic, RoleController, wrongPriv, ""); st != AckRoleTaken {
		t.Fatalf("wrong pubkey UDP rebind status=%d, want AckRoleTaken", st)
	}

	// Legacy 70B WSS rebind with matching slot_secret must be rejected.
	wssURL := "ws://" + srv.WSSAddr() + "/relay/v1/ws"
	wLeg, _, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wLeg: %v", err)
	}
	defer wLeg.Close()
	if err := wLeg.WriteMessage(ws.OpcodeBinary, makeBindProof(pubTag, BindModePublic, RoleController, [16]byte{}, 0, make([]byte, 32), slotSecret, "")); err != nil {
		t.Fatalf("write legacy wss proof: %v", err)
	}
	if _, ack, err := wLeg.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckRoleTaken {
		t.Fatalf("legacy WSS rebind over pinned slot err=%v ack=%x", err, ack)
	}

	// Replaying captured UDP 166B BindProof onto WSS must be rejected (cookie mismatch).
	wReplay, _, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wReplay: %v", err)
	}
	defer wReplay.Close()
	if err := wReplay.WriteMessage(ws.OpcodeBinary, capturedUDPProof); err != nil {
		t.Fatalf("write replayed proof: %v", err)
	}
	if _, ack, err := wReplay.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckBadCookie {
		t.Fatalf("replayed UDP proof on WSS err=%v ack=%x, want AckBadCookie", err, ack)
	}

	// Valid WSS BindInit->BindCookie + 166B signed proof succeeds.
	wOK, _, err := ws.Dial(ctx, wssURL, nil, nil, wire.MaxFrameBytes)
	if err != nil {
		t.Fatalf("dial wOK: %v", err)
	}
	defer wOK.Close()
	var wNonce [16]byte
	_, _ = rand.Read(wNonce[:])
	if err := wOK.WriteMessage(ws.OpcodeBinary, makeBindInit(pubTag, BindModePublic, RoleController, wNonce)); err != nil {
		t.Fatalf("wss BindInit: %v", err)
	}
	_, wCkRaw, err := wOK.ReadMessage()
	if err != nil {
		t.Fatalf("wss BindCookie: %v", err)
	}
	wCk, err := wire.DecodeFrame(wCkRaw)
	if err != nil || wCk.Header.Type != wire.TypeBindCookie {
		t.Fatalf("decode wss BindCookie: %v", err)
	}
	_, wProof := makeSignedBindProof(pubTag, BindModePublic, RoleController, wNonce, binary.BigEndian.Uint32(wCk.Payload[18:22]), wCk.Payload[22:54], slotPriv, "")
	if err := wOK.WriteMessage(ws.OpcodeBinary, wProof); err != nil {
		t.Fatalf("wss signed BindProof: %v", err)
	}
	if _, ack, err := wOK.ReadMessage(); err != nil || ack[wire.HeaderBytes] != AckOK {
		t.Fatalf("valid WSS signed rebind err=%v ack=%x", err, ack)
	}

	// Private mode with trailing 96B Ed25519 proof (72 + tLen + 96).
	st, _ = bindUDPSigned(t, c1, privTag, BindModePrivate, RoleController, slotPriv, privTok)
	if st != AckOK {
		t.Fatalf("signed private bind status=%d", st)
	}
	if st := bindUDP(t, c2, privTag, BindModePrivate, RoleController, slotSecret, privTok); st != AckRoleTaken {
		t.Fatalf("legacy private rebind over pinned slot status=%d, want AckRoleTaken", st)
	}
	if st, _ := bindUDPSigned(t, c2, privTag, BindModePrivate, RoleController, slotPriv, ""); st != AckOK {
		t.Fatalf("signed private rebind with empty ticket inside grace status=%d, want AckOK", st)
	}
}

func TestIPLimiterLRUEvictionOrder(t *testing.T) {
	l := NewIPLimiter(0.001, 2, 32) // 2 entries per shard
	shardOf := func(a netip.Addr) int {
		b := normalizeAddrKey(a).As16()
		var sum uint32 = 2166136261
		for _, c := range b {
			sum ^= uint32(c)
			sum *= 16777619
		}
		return int(sum % ipLimiterShards)
	}
	var addrs []netip.Addr
	targetShard := -1
	for i := 1; i < 255 && len(addrs) < 3; i++ {
		a := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		sh := shardOf(a)
		if targetShard == -1 {
			targetShard = sh
		}
		if sh == targetShard {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) < 3 {
		t.Fatal("failed to find 3 colliding IPv4 addresses")
	}
	addrA, addrB, addrC := addrs[0], addrs[1], addrs[2]
	t0 := time.Unix(1_700_000_000, 0).UTC()
	// Exhaust A at t0, exhaust B at t0+1s, touch A at t0+2s so B becomes LRU.
	if !l.Allow(addrA, t0) || !l.Allow(addrA, t0) {
		t.Fatal("A burst")
	}
	if !l.Allow(addrB, t0.Add(time.Second)) || !l.Allow(addrB, t0.Add(time.Second)) {
		t.Fatal("B burst")
	}
	if l.Allow(addrA, t0.Add(2*time.Second)) {
		t.Fatal("A should be depleted")
	}
	// Advance past active eviction guard; C must evict B (LRU), keeping A (MRU).
	tLater := t0.Add(20 * time.Second)
	if !l.Allow(addrC, tLater) {
		t.Fatal("C should pass after evicting LRU")
	}
	if l.Allow(addrA, tLater) {
		t.Fatal("A (MRU) must still be retained and rate limited")
	}
	if !l.Allow(addrB, tLater) {
		t.Fatal("B (LRU) should have been evicted and get a fresh bucket")
	}
}

type hijackRW struct {
	conn net.Conn
	rw   *bufio.ReadWriter
}

func (h *hijackRW) Header() http.Header         { return http.Header{} }
func (h *hijackRW) Write(b []byte) (int, error) { return len(b), nil }
func (h *hijackRW) WriteHeader(int)             {}
func (h *hijackRW) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, h.rw, nil
}

type gatedWriteConn struct {
	net.Conn
	armed         atomic.Bool
	writes        atomic.Int64
	secondStarted chan struct{}
	secondOnce    sync.Once
	releaseSecond chan struct{}
}

func (g *gatedWriteConn) Write(p []byte) (int, error) {
	if g.armed.Load() {
		n := g.writes.Add(1)
		if n == 2 {
			g.secondOnce.Do(func() { close(g.secondStarted) })
			<-g.releaseSecond
		}
	}
	return g.Conn.Write(p)
}

func TestWSSEndpointResetsDropsOnEachSuccessfulWrite(t *testing.T) {
	rawSrv, rawCli := net.Pipe()
	defer rawCli.Close()
	go func() { _, _ = io.Copy(io.Discard, rawCli) }()

	gw := &gatedWriteConn{
		Conn:          rawSrv,
		secondStarted: make(chan struct{}),
		releaseSecond: make(chan struct{}),
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/relay/v1/ws", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Proto = "HTTP/1.1"
	req.ProtoMajor = 1
	req.ProtoMinor = 1
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")

	br := bufio.NewReader(gw)
	bw := bufio.NewWriter(gw)
	hrw := &hijackRW{conn: gw, rw: bufio.NewReadWriter(br, bw)}
	wsConn, err := ws.Upgrade(hrw, req, ws.UpgradeOptions{MaxMessageBytes: wire.MaxFrameBytes})
	if err != nil {
		t.Fatalf("ws.Upgrade: %v", err)
	}
	defer wsConn.Close()
	gw.armed.Store(true)

	ep := newWSSEndpoint(wsConn)
	defer ep.close()
	for i := 0; i < wssQueueCap; i++ {
		if !ep.sendFrame([]byte{byte(i)}) {
			t.Fatalf("frame %d unexpectedly dropped", i)
		}
	}
	if ep.sendFrame([]byte{0xFF}) {
		t.Fatal("expected overflow drop on full queue")
	}
	if ep.drops.Load() != 1 {
		t.Fatalf("drops before write = %d, want 1", ep.drops.Load())
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		ep.writeLoop()
	}()
	select {
	case <-gw.secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second write")
	}
	if got := ep.drops.Load(); got != 0 {
		close(gw.releaseSecond)
		ep.close()
		<-done
		t.Fatalf("drops after successful write while queue non-empty = %d, want 0", got)
	}
	close(gw.releaseSecond)
	ep.close()
	<-done
}

func TestTokenBucketBPSToBytesFloor(t *testing.T) {
	if got := bpsToBytesPerSec(0); got != 0 {
		t.Fatalf("bpsToBytesPerSec(0) = %d, want 0", got)
	}
	for _, bps := range []int64{1, 7, 8} {
		if got := bpsToBytesPerSec(bps); got != 1 {
			t.Fatalf("bpsToBytesPerSec(%d) = %d, want 1", bps, got)
		}
	}
	if got := bpsToBytesPerSec(9); got != 2 {
		t.Fatalf("bpsToBytesPerSec(9) = %d, want 2", got)
	}
	if got := bpsToBytesPerSec(1<<63 - 1); got <= 0 {
		t.Fatalf("bpsToBytesPerSec(MaxInt64) = %d, want > 0", got)
	}

	cfg := DefaultConfig()
	cfg.GlobalMaxBps = 4
	cfg.SessionMaxBps = 4
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	defer srv.Close()
	if srv.globalLimiter == nil {
		t.Fatal("expected non-nil globalLimiter when GlobalMaxBps=4")
	}
	var tag, s1 [16]byte
	_, _ = rand.Read(tag[:])
	_, _ = rand.Read(s1[:])
	now := time.Now().UTC()
	ep := &udpEndpoint{addr: netip.MustParseAddrPort("127.0.0.1:1000"), send: func(netip.AddrPort, []byte) bool { return true }}
	if st := srv.sessions.bind(tag, BindModePublic, RoleController, s1, ep, "ip:127.0.0.1", 0, now); st != AckOK {
		t.Fatalf("bind status=%d", st)
	}
	srv.sessions.mu.Lock()
	sess := srv.sessions.sessions[tag]
	lim := sess.limiter
	srv.sessions.mu.Unlock()
	if lim == nil {
		t.Fatal("expected non-nil session limiter when SessionMaxBps=4")
	}
}

func TestWSSEndpointDetachO1AndRejectsSecondActiveBinding(t *testing.T) {
	st := newSessionTable(16, 16, 15*time.Second, 60*time.Second, 0)
	now := time.Now().UTC()
	ep1 := &wssEndpoint{queue: make(chan []byte, 1), done: make(chan struct{})}
	ep2 := &wssEndpoint{queue: make(chan []byte, 1), done: make(chan struct{})}
	var tag1, tag2, sec1, sec2 [16]byte
	tag1[0], tag2[0], sec1[0], sec2[0] = 1, 2, 3, 4

	if code := st.bind(tag1, BindModePublic, RoleController, sec1, ep1, "ip:1.1.1.1", 0, now); code != AckOK {
		t.Fatalf("ep1 bind tag1 = %d", code)
	}
	// Same wssEndpoint cannot simultaneously bind a second active session.
	if code := st.bind(tag2, BindModePublic, RoleController, sec2, ep1, "ip:1.1.1.1", 0, now); code != AckRoleTaken {
		t.Fatalf("ep1 bind second active session = %d, want AckRoleTaken", code)
	}
	// Rebinding tag1 to ep2 replaces ep1; detaching stale ep1 must leave ep2 intact.
	if code := st.bind(tag1, BindModePublic, RoleController, sec1, ep2, "ip:1.1.1.1", 0, now); code != AckOK {
		t.Fatalf("ep2 rebind tag1 = %d", code)
	}
	st.detachEndpoint(ep1)
	st.mu.Lock()
	gotEp := st.sessions[tag1].controller.endpoint
	st.mu.Unlock()
	if gotEp != ep2 {
		t.Fatalf("detaching stale ep1 cleared active ep2")
	}
	st.detachEndpoint(ep2)
	st.mu.Lock()
	gotEp = st.sessions[tag1].controller.endpoint
	st.mu.Unlock()
	if gotEp != nil {
		t.Fatalf("detaching active ep2 did not clear slot endpoint")
	}
}

func TestPrivateRebindGraceDoesNotExtendIndefinitely(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	baseNow := time.Unix(1_700_000_000, 0).UTC()
	var clockUnix atomic.Int64
	clockUnix.Store(baseNow.Unix())

	cfg := DefaultConfig()
	cfg.RelayID = "relay-grace"
	cfg.PublicMode = false
	cfg.PrivateMode = true
	cfg.TicketVerifyPubKeyHex = hex.EncodeToString(pub)
	srv, err := NewRelayServer(cfg, WithClock(func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }), WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	defer srv.Close()

	udpAddr, _ := net.ResolveUDPAddr("udp", srv.UDPAddr())
	c1, _ := net.DialUDP("udp", nil, udpAddr)
	defer c1.Close()
	c2, _ := net.DialUDP("udp", nil, udpAddr)
	defer c2.Close()

	var tag, sCtrl [16]byte
	_, _ = rand.Read(tag[:])
	_, _ = rand.Read(sCtrl[:])
	sessHex := hex.EncodeToString(tag[:])

	tok1, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-grace", SessionIDHex: sessHex, Role: ticket.RoleController, UserHash: strings.Repeat("c", 32), ExpMs: baseNow.Add(time.Minute).UnixMilli()})
	if st := bindUDP(t, c1, tag, BindModePrivate, RoleController, sCtrl, tok1); st != AckOK {
		t.Fatalf("initial bind status=%d", st)
	}

	// Within grace (4m past ticket expiry): rebind succeeds, without bumping lastActiveAt.
	clockUnix.Store(baseNow.Add(5 * time.Minute).Unix())
	if st := bindUDP(t, c2, tag, BindModePrivate, RoleController, sCtrl, tok1); st != AckOK {
		t.Fatalf("grace rebind status=%d, want AckOK", st)
	}
	srv.sessions.mu.Lock()
	lastAct := srv.sessions.sessions[tag].lastActiveAt
	srv.sessions.mu.Unlock()
	if !lastAct.Equal(baseNow) {
		t.Fatalf("grace rebind bumped lastActiveAt from %v to %v", baseNow, lastAct)
	}

	// Past grace (11m past ticket expiry): expired ticket must be rejected.
	clockUnix.Store(baseNow.Add(12 * time.Minute).Unix())
	if st := bindUDP(t, c2, tag, BindModePrivate, RoleController, sCtrl, tok1); st != AckBadTicket {
		t.Fatalf("post-grace expired rebind status=%d, want AckBadTicket", st)
	}

	// Fresh valid ticket restores binding.
	tok2, _ := ticket.Sign(priv, ticket.Claims{V: 1, RelayID: "relay-grace", SessionIDHex: sessHex, Role: ticket.RoleController, UserHash: strings.Repeat("c", 32), ExpMs: baseNow.Add(15 * time.Minute).UnixMilli()})
	if st := bindUDP(t, c2, tag, BindModePrivate, RoleController, sCtrl, tok2); st != AckOK {
		t.Fatalf("fresh ticket rebind status=%d, want AckOK", st)
	}
}

func writeSelfSignedCertWithSerial(t *testing.T, certFile, keyFile string, serial int64, modTime time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.Chtimes(certFile, modTime, modTime); err != nil {
		t.Fatalf("chtimes cert: %v", err)
	}
	if err := os.Chtimes(keyFile, modTime, modTime); err != nil {
		t.Fatalf("chtimes key: %v", err)
	}
}

func TestTLSCertDynamicReloadAndPartialWriteFallback(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	t0 := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	writeSelfSignedCertWithSerial(t, certFile, keyFile, 1, t0)

	cfg := DefaultConfig()
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	srv, err := NewRelayServer(cfg, WithUDPListenAddr("127.0.0.1:0"), WithWSSListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatalf("NewRelayServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	fetchSerial := func() int64 {
		t.Helper()
		conn, err := tls.Dial("tcp", srv.WSSAddr(), &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			t.Fatal("no peer certificates")
		}
		return certs[0].SerialNumber.Int64()
	}

	if got := fetchSerial(); got != 1 {
		t.Fatalf("initial cert serial = %d, want 1", got)
	}

	// Simulate transient partial write during rotation: must fall back to cert 1.
	if err := os.WriteFile(certFile, []byte("-----BEGIN CERTIFICATE-----\ntruncated"), 0o600); err != nil {
		t.Fatalf("write truncated cert: %v", err)
	}
	t1 := t0.Add(2 * time.Second)
	_ = os.Chtimes(certFile, t1, t1)
	if got := fetchSerial(); got != 1 {
		t.Fatalf("cert serial after partial write = %d, want 1", got)
	}

	// Write valid rotated cert 2: must reload dynamically without restarting.
	writeSelfSignedCertWithSerial(t, certFile, keyFile, 2, t0.Add(4*time.Second))
	if got := fetchSerial(); got != 2 {
		t.Fatalf("reloaded cert serial = %d, want 2", got)
	}
}
