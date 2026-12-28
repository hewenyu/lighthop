package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
