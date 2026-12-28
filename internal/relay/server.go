package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hewenyu/lighthop/internal/ticket"
	"github.com/hewenyu/lighthop/internal/wire"
	"github.com/hewenyu/lighthop/internal/ws"
)

const (
	wssQueueCap            = 64
	wssWriteTimeout        = 1500 * time.Millisecond
	wssInitialBindTimeout  = 5 * time.Second
	wssMaxConsecutiveDrops = 256
	minMaxWSSConns         = 128
)

type certReloader struct {
	certFile    string
	keyFile     string
	logger      *slog.Logger
	mu          sync.RWMutex
	cert        *tls.Certificate
	certModTime time.Time
	keyModTime  time.Time
	certSize    int64
	keySize     int64
}

func newCertReloader(certFile, keyFile string, logger *slog.Logger) (*certReloader, error) {
	certInfo, err := os.Stat(certFile)
	if err != nil {
		return nil, fmt.Errorf("stat tls cert %s: %w", certFile, err)
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil {
		return nil, fmt.Errorf("stat tls key %s: %w", keyFile, err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls key pair: %w", err)
	}
	return &certReloader{
		certFile:    certFile,
		keyFile:     keyFile,
		logger:      logger,
		cert:        &cert,
		certModTime: certInfo.ModTime(),
		keyModTime:  keyInfo.ModTime(),
		certSize:    certInfo.Size(),
		keySize:     keyInfo.Size(),
	}, nil
}

func (r *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	certInfo, err1 := os.Stat(r.certFile)
	keyInfo, err2 := os.Stat(r.keyFile)

	r.mu.RLock()
	cached := r.cert
	unchanged := err1 == nil && err2 == nil &&
		certInfo.ModTime().Equal(r.certModTime) &&
		keyInfo.ModTime().Equal(r.keyModTime) &&
		certInfo.Size() == r.certSize &&
		keyInfo.Size() == r.keySize
	r.mu.RUnlock()

	if err1 != nil || err2 != nil || unchanged {
		return cached, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if certInfo.ModTime().Equal(r.certModTime) &&
		keyInfo.ModTime().Equal(r.keyModTime) &&
		certInfo.Size() == r.certSize &&
		keyInfo.Size() == r.keySize {
		return r.cert, nil
	}
	next, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.logger != nil {
			r.logger.Warn("tls certificate reload failed; keeping cached certificate", "err", err)
		}
		return r.cert, nil
	}
	r.cert = &next
	r.certModTime = certInfo.ModTime()
	r.keyModTime = keyInfo.ModTime()
	r.certSize = certInfo.Size()
	r.keySize = keyInfo.Size()
	return r.cert, nil
}

type Stats struct {
	ActiveSessions         int    `json:"active_sessions"`
	ForwardedFrames        uint64 `json:"forwarded_frames"`
	ForwardedBusinessBytes uint64 `json:"forwarded_business_bytes"`
	DroppedRateLimitFrames uint64 `json:"dropped_rate_limit_frames"`
	DroppedBadCookieFrames uint64 `json:"dropped_bad_cookie_frames"`
	DroppedBadTicketFrames uint64 `json:"dropped_bad_ticket_frames"`
	DroppedUnauthFrames    uint64 `json:"dropped_unauth_frames"`
	STUNResponses          uint64 `json:"stun_responses"`
}

type ServerOption func(*serverOpts)

type serverOpts struct {
	logger  *slog.Logger
	clock   func() time.Time
	udpAddr string
	wssAddr string
	useWSS  bool
}

func WithLogger(logger *slog.Logger) ServerOption {
	return func(o *serverOpts) { o.logger = logger }
}

func WithClock(clock func() time.Time) ServerOption {
	return func(o *serverOpts) { o.clock = clock }
}

func WithUDPListenAddr(addr string) ServerOption {
	return func(o *serverOpts) { o.udpAddr = addr }
}

func WithWSSListenAddr(addr string) ServerOption {
	return func(o *serverOpts) {
		o.wssAddr = addr
		o.useWSS = true
	}
}

type wssEndpoint struct {
	conn   *ws.Conn
	queue  chan []byte
	done   chan struct{}
	once   sync.Once
	drops  atomic.Uint64
	sender netip.AddrPort

	bindMu    sync.Mutex
	bound     bool
	boundTag  [16]byte
	boundRole byte
}

func (e *wssEndpoint) binding() ([16]byte, byte, bool) {
	e.bindMu.Lock()
	defer e.bindMu.Unlock()
	return e.boundTag, e.boundRole, e.bound
}

func (e *wssEndpoint) isBound() bool {
	e.bindMu.Lock()
	defer e.bindMu.Unlock()
	return e.bound
}

func (e *wssEndpoint) setBinding(tag [16]byte, role byte) {
	e.bindMu.Lock()
	e.bound = true
	e.boundTag = tag
	e.boundRole = role
	e.bindMu.Unlock()
}

func (e *wssEndpoint) clearBinding() ([16]byte, byte, bool) {
	e.bindMu.Lock()
	defer e.bindMu.Unlock()
	if !e.bound {
		return [16]byte{}, 0, false
	}
	tag, role := e.boundTag, e.boundRole
	e.bound = false
	e.boundTag = [16]byte{}
	e.boundRole = 0
	return tag, role, true
}

func newWSSEndpoint(conn *ws.Conn) *wssEndpoint {
	var ap netip.AddrPort
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta != nil {
		if addr, ok2 := netip.AddrFromSlice(ta.IP); ok2 {
			ap = netip.AddrPortFrom(addr.Unmap(), uint16(ta.Port))
		}
	}
	return &wssEndpoint{
		conn:   conn,
		queue:  make(chan []byte, wssQueueCap),
		done:   make(chan struct{}),
		sender: ap,
	}
}

func (e *wssEndpoint) sendFrame(raw []byte) bool {
	cp := make([]byte, len(raw))
	copy(cp, raw)
	select {
	case <-e.done:
		return false
	default:
	}

	select {
	case e.queue <- cp:
		return true
	default:
		// Drop oldest queued frame to bound memory and keep latency flat on slow readers.
		select {
		case <-e.queue:
		default:
		}
		select {
		case e.queue <- cp:
		default:
		}
		if e.drops.Add(1) >= wssMaxConsecutiveDrops {
			e.close()
		}
		return false
	}
}

func (e *wssEndpoint) isWSS() bool             { return true }
func (e *wssEndpoint) udpAddr() netip.AddrPort { return e.sender }
func (e *wssEndpoint) sameAs(other relayEndpoint) bool {
	o, ok := other.(*wssEndpoint)
	return ok && o == e
}

func (e *wssEndpoint) close() {
	e.once.Do(func() {
		close(e.done)
		_ = e.conn.Close()
	})
}

func (e *wssEndpoint) writeLoop() {
	defer e.close()
	for {
		select {
		case <-e.done:
			return
		case msg := <-e.queue:
			if err := e.conn.WriteMessageTimeout(ws.OpcodeBinary, msg, wssWriteTimeout); err != nil {
				return
			}
			e.drops.Store(0)
		}
	}
}

type RelayServer struct {
	cfg           Config
	logger        *slog.Logger
	clock         func() time.Time
	idleTimeout   time.Duration
	cookieSecret  [32]byte
	ticketPub     ed25519.PublicKey
	sessions      *sessionTable
	globalLimiter *TokenBucket
	stunLimiter   *IPLimiter
	maxWSSConns   int

	udpConn    *net.UDPConn
	httpLn     net.Listener
	httpServer *http.Server

	wssMu    sync.Mutex
	wssConns map[*wssEndpoint]struct{}
	wssCount int
	stopped  bool

	forwardedFrames        atomic.Uint64
	forwardedBusinessBytes atomic.Uint64
	droppedRateLimit       atomic.Uint64
	droppedBadCookie       atomic.Uint64
	droppedBadTicket       atomic.Uint64
	droppedUnauth          atomic.Uint64
	stunResponses          atomic.Uint64

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewRelayServer(cfg Config, opts ...ServerOption) (*RelayServer, error) {
	var o serverOpts
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if o.udpAddr != "" {
		cfg.UDPListenAddr = o.udpAddr
	}
	if o.useWSS {
		cfg.ListenAddr = o.wssAddr
	}

	var ticketPub ed25519.PublicKey
	if cfg.PrivateMode {
		raw, err := hex.DecodeString(strings.TrimSpace(cfg.TicketVerifyPubKeyHex))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("private_mode requires a valid 64-hex ticket_verify_pubkey_hex")
		}
		ticketPub = ed25519.PublicKey(raw)
	}

	clock := o.clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, fmt.Errorf("generate cookie secret: %w", err)
	}

	halfOpen := time.Duration(cfg.HalfOpenTimeoutMs) * time.Millisecond
	if halfOpen <= 0 {
		halfOpen = 15 * time.Second
	}
	idle := time.Duration(cfg.IdleTimeoutMs) * time.Millisecond
	if idle <= 0 {
		idle = 60 * time.Second
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = 4096
	}
	maxPerOwner := cfg.MaxSessionsPerOwner
	if maxPerOwner <= 0 {
		maxPerOwner = 64
	}

	udpAddr := cfg.UDPListenAddr
	if udpAddr == "" {
		udpAddr = cfg.ListenAddr
	}
	udpConn, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", udpAddr, err)
	}
	uc, ok := udpConn.(*net.UDPConn)
	if !ok {
		_ = udpConn.Close()
		return nil, errors.New("unexpected non-UDP PacketConn")
	}

	httpLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("listen tcp %s: %w", cfg.ListenAddr, err)
	}

	s := &RelayServer{
		cfg:           cfg,
		logger:        o.logger,
		clock:         clock,
		idleTimeout:   idle,
		cookieSecret:  secret,
		ticketPub:     ticketPub,
		sessions:      newSessionTable(maxSess, maxPerOwner, halfOpen, idle, cfg.SessionMaxBps),
		globalLimiter: NewTokenBucket(bpsToBytesPerSec(cfg.GlobalMaxBps), 0, clock()),
		stunLimiter:   NewIPLimiter(20, 40, 32768),
		maxWSSConns:   max(minMaxWSSConns, 2*maxSess),
		udpConn:       uc,
		httpLn:        httpLn,
		wssConns:      make(map[*wssEndpoint]struct{}),
		stopCh:        make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /relay/v1/ws", s.handleWSS)
	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	s.wg.Add(2)
	go s.udpLoop()
	go s.reapLoop()
	return s, nil
}

func (s *RelayServer) UDPAddr() string {
	return s.udpConn.LocalAddr().String()
}

func (s *RelayServer) WSSAddr() string {
	return s.httpLn.Addr().String()
}

func (s *RelayServer) Stats() Stats {
	return Stats{
		ActiveSessions:         s.sessions.count(),
		ForwardedFrames:        s.forwardedFrames.Load(),
		ForwardedBusinessBytes: s.forwardedBusinessBytes.Load(),
		DroppedRateLimitFrames: s.droppedRateLimit.Load(),
		DroppedBadCookieFrames: s.droppedBadCookie.Load(),
		DroppedBadTicketFrames: s.droppedBadTicket.Load(),
		DroppedUnauthFrames:    s.droppedUnauth.Load(),
		STUNResponses:          s.stunResponses.Load(),
	}
}

func (s *RelayServer) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
			reloader, rerr := newCertReloader(s.cfg.TLSCertFile, s.cfg.TLSKeyFile, s.logger)
			if rerr != nil {
				errCh <- rerr
				return
			}
			tlsCfg := &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.getCertificate,
			}
			err = s.httpServer.Serve(tls.NewListener(s.httpLn, tlsCfg))
		} else {
			err = s.httpServer.Serve(s.httpLn)
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		_ = s.Close()
		return <-errCh
	case err := <-errCh:
		_ = s.Close()
		return err
	}
}

func (s *RelayServer) Close() error {
	var closeErr error
	s.stopOnce.Do(func() {
		close(s.stopCh)
		var errs []error
		if s.udpConn != nil {
			_ = s.udpConn.Close()
		}
		if s.httpServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.httpServer.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if s.httpLn != nil {
			_ = s.httpLn.Close()
		}
		s.wssMu.Lock()
		s.stopped = true
		conns := make([]*wssEndpoint, 0, len(s.wssConns))
		for ep := range s.wssConns {
			conns = append(conns, ep)
		}
		s.wssMu.Unlock()
		for _, ep := range conns {
			ep.close()
		}
		s.wg.Wait()
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

func (s *RelayServer) reapLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.sessions.reap(s.clock())
		}
	}
}

func (s *RelayServer) sendUDP(addr netip.AddrPort, raw []byte) bool {
	if s.udpConn == nil {
		return false
	}
	_, err := s.udpConn.WriteToUDPAddrPort(raw, addr)
	return err == nil
}

func (s *RelayServer) udpLoop() {
	defer s.wg.Done()
	var buf [2048]byte
	for {
		n, remote, err := s.udpConn.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				continue
			}
		}
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		pkt := buf[:n]
		now := s.clock()

		kind, err := wire.ClassifyDatagram(pkt)
		if err != nil {
			continue
		}
		if kind == wire.DatagramStun {
			if !s.stunLimiter.Allow(remote.Addr(), now) {
				continue
			}
			if resp, ok := buildSTUNBindingResponse(pkt, remote); ok {
				s.stunResponses.Add(1)
				s.sendUDP(remote, resp)
			}
			continue
		}
		ep := &udpEndpoint{addr: remote, send: s.sendUDP}
		s.handleFrame(ep, pkt, true, now)
	}
}

func (s *RelayServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Stats())
}

func (s *RelayServer) handleWSS(w http.ResponseWriter, r *http.Request) {
	s.wssMu.Lock()
	if s.stopped || s.wssCount >= s.maxWSSConns {
		s.wssMu.Unlock()
		http.Error(w, "too many websocket connections", http.StatusServiceUnavailable)
		return
	}
	s.wssCount++
	s.wssMu.Unlock()

	conn, err := ws.Upgrade(w, r, ws.UpgradeOptions{
		MaxMessageBytes: wire.MaxFrameBytes,
		CheckOrigin: func(req *http.Request) bool {
			return req.Header.Get("Origin") == ""
		},
	})
	if err != nil {
		s.wssMu.Lock()
		s.wssCount--
		s.wssMu.Unlock()
		return
	}
	ep := newWSSEndpoint(conn)
	s.wssMu.Lock()
	if s.stopped {
		s.wssCount--
		s.wssMu.Unlock()
		ep.close()
		return
	}
	s.wssConns[ep] = struct{}{}
	s.wssMu.Unlock()
	defer func() {
		s.wssMu.Lock()
		delete(s.wssConns, ep)
		s.wssCount--
		s.wssMu.Unlock()
		s.sessions.detachEndpoint(ep)
		ep.close()
	}()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		ep.writeLoop()
	}()

	bindDeadline := time.Now().Add(wssInitialBindTimeout)
	for {
		nowWall := time.Now()
		readDeadline := nowWall.Add(s.idleTimeout)
		if !ep.isBound() {
			if !nowWall.Before(bindDeadline) {
				break
			}
			if bindDeadline.Before(readDeadline) {
				readDeadline = bindDeadline
			}
		}
		_ = conn.SetReadDeadline(readDeadline)
		op, payload, err := conn.ReadMessage()
		if err != nil {
			break
		}
		if op != ws.OpcodeBinary {
			break
		}
		if _, err := wire.ValidateFrame(payload); err != nil {
			break
		}
		s.handleFrame(ep, payload, false, s.clock())
	}
	ep.close()
	<-writerDone
}

func (s *RelayServer) handleFrame(ep relayEndpoint, raw []byte, requireCookie bool, now time.Time) {
	hdr, err := wire.ValidateFrame(raw)
	if err != nil {
		return
	}
	payload := raw[wire.HeaderBytes:]

	switch hdr.Type {
	case wire.TypeBindInit:
		s.handleBindInit(ep, hdr, payload, requireCookie, now)
	case wire.TypeBindProof:
		s.handleBindProof(ep, hdr, payload, requireCookie, now)
	case wire.TypeHandshakeMsg1, wire.TypeHandshakeMsg2, wire.TypeE2eeData:
		s.handleForward(ep, hdr, raw, now)
	}
}

func (s *RelayServer) sendBindAck(ep relayEndpoint, tag [16]byte, status, role byte) {
	frame, err := wire.EncodeFrame(wire.Frame{
		Header: wire.Header{
			Type:       wire.TypeBindAck,
			SessionTag: tag,
		},
		Payload: encodeBindAckPayload(status, role),
	})
	if err == nil {
		ep.sendFrame(frame)
	}
}

func (s *RelayServer) handleBindInit(ep relayEndpoint, hdr wire.Header, payload []byte, isUDP bool, now time.Time) {
	// Zero-amplification guard: drop UDP BindInit packets smaller than 128B without replying.
	if isUDP && wire.HeaderBytes+len(payload) < MinBindInitFrameBytes {
		return
	}
	if len(payload) < BindInitPayloadMin {
		return
	}
	mode := payload[0]
	role := payload[1]
	if (mode != BindModePublic && mode != BindModePrivate) || (role != RoleController && role != RoleHost) {
		return
	}
	if (mode == BindModePublic && !s.cfg.PublicMode) || (mode == BindModePrivate && !s.cfg.PrivateMode) {
		s.sendBindAck(ep, hdr.SessionTag, AckModeDisabled, role)
		return
	}
	var nonce [16]byte
	copy(nonce[:], payload[2:18])
	tsSec := uint32(now.Unix())
	cookie := computeBindCookie(s.cookieSecret, ep.udpAddr(), hdr.SessionTag, mode, role, nonce, tsSec)

	out := make([]byte, BindCookiePayloadLen)
	out[0] = mode
	out[1] = role
	copy(out[2:18], nonce[:])
	binary.BigEndian.PutUint32(out[18:22], tsSec)
	copy(out[22:54], cookie[:])

	frame, err := wire.EncodeFrame(wire.Frame{
		Header: wire.Header{
			Type:       wire.TypeBindCookie,
			SessionTag: hdr.SessionTag,
		},
		Payload: out,
	})
	if err == nil {
		ep.sendFrame(frame)
	}
}

func (s *RelayServer) handleBindProof(ep relayEndpoint, hdr wire.Header, payload []byte, requireCookie bool, now time.Time) {
	if len(payload) < BindProofPublicLen {
		return
	}
	mode := payload[0]
	role := payload[1]
	if (mode != BindModePublic && mode != BindModePrivate) || (role != RoleController && role != RoleHost) {
		return
	}
	if (mode == BindModePublic && !s.cfg.PublicMode) || (mode == BindModePrivate && !s.cfg.PrivateMode) {
		s.sendBindAck(ep, hdr.SessionTag, AckModeDisabled, role)
		return
	}

	failAck := AckBadCookie
	if mode == BindModePrivate {
		failAck = AckBadTicket
	}

	var nonce [16]byte
	copy(nonce[:], payload[2:18])
	tsSec := binary.BigEndian.Uint32(payload[18:22])
	cookie := payload[22:54]
	var secret [16]byte
	copy(secret[:], payload[54:70])

	if secret == ([16]byte{}) {
		s.droppedUnauth.Add(1)
		s.sendBindAck(ep, hdr.SessionTag, failAck, role)
		return
	}

	var (
		ticketBytes  []byte
		hasSlotProof bool
		proof96      []byte
		slotPK       [ed25519.PublicKeySize]byte
	)
	if mode == BindModePublic {
		switch len(payload) {
		case BindProofPublicLen:
		case BindProofPublicSignedLen:
			hasSlotProof = true
			proof96 = payload[BindProofPublicLen:BindProofPublicSignedLen]
		default:
			s.droppedUnauth.Add(1)
			s.sendBindAck(ep, hdr.SessionTag, AckBadCookie, role)
			return
		}
	} else {
		switch {
		case len(payload) == BindProofPublicLen:
		case len(payload) >= BindProofPrivateMin:
			tLen := int(binary.BigEndian.Uint16(payload[70:72]))
			if 72+tLen == len(payload) {
				ticketBytes = payload[72 : 72+tLen]
			} else if 72+tLen+BindProofSlotProofLen == len(payload) {
				ticketBytes = payload[72 : 72+tLen]
				hasSlotProof = true
				proof96 = payload[72+tLen : 72+tLen+BindProofSlotProofLen]
			} else {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
		default:
			s.droppedBadTicket.Add(1)
			s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
			return
		}
	}

	// Signed slot proofs always verify the server-issued cookie on both UDP and WSS to block cross-transport replay.
	if requireCookie || hasSlotProof {
		nowSec := now.Unix()
		diff := nowSec - int64(tsSec)
		if diff < -5 || diff > BindCookieTTLSec {
			s.droppedBadCookie.Add(1)
			s.sendBindAck(ep, hdr.SessionTag, AckBadCookie, role)
			return
		}
		want := computeBindCookie(s.cookieSecret, ep.udpAddr(), hdr.SessionTag, mode, role, nonce, tsSec)
		if subtle.ConstantTimeCompare(cookie, want[:]) != 1 {
			s.droppedBadCookie.Add(1)
			s.sendBindAck(ep, hdr.SessionTag, AckBadCookie, role)
			return
		}
	}

	if hasSlotProof {
		var ok bool
		slotPK, ok = verifySlotProof(hdr.SessionTag, payload[:BindProofPublicLen], secret, proof96)
		if !ok {
			s.droppedUnauth.Add(1)
			s.sendBindAck(ep, hdr.SessionTag, failAck, role)
			return
		}
	}

	ownerKey := "ip:" + normalizeAddrKey(ep.udpAddr().Addr()).String()
	var (
		ticketMaxBps   int64
		ticketVerified bool
		ticketExp      time.Time
	)

	if mode == BindModePrivate {
		existingOwner, existingBps, existingExp, withinGrace, matched := s.sessions.matchesBoundSlot(hdr.SessionTag, mode, role, secret, now)
		if matched && withinGrace {
			ownerKey = existingOwner
			ticketMaxBps = existingBps
			ticketExp = existingExp
			if len(ticketBytes) > 0 && !existingExp.IsZero() && now.After(existingExp) {
				if claims, err := ticket.Verify(s.ticketPub, string(ticketBytes), s.cfg.RelayID, now); err == nil {
					if sessID, serr := ticket.ParseSessionIDHex(claims.SessionIDHex); serr == nil && sessID == hdr.SessionTag {
						wantRole := ticket.RoleController
						if role == RoleHost {
							wantRole = ticket.RoleHost
						}
						if claims.Role == wantRole && subtle.ConstantTimeCompare([]byte("user:"+claims.UserHash), []byte(existingOwner)) == 1 {
							ticketVerified = true
							ticketExp = time.UnixMilli(claims.ExpMs).UTC()
							ticketMaxBps = claims.MaxBps
						}
					}
				}
			}
		} else {
			if len(ticketBytes) == 0 {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			claims, err := ticket.Verify(s.ticketPub, string(ticketBytes), s.cfg.RelayID, now)
			if err != nil {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			sessID, err := ticket.ParseSessionIDHex(claims.SessionIDHex)
			if err != nil || sessID != hdr.SessionTag {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			wantRole := ticket.RoleController
			if role == RoleHost {
				wantRole = ticket.RoleHost
			}
			if claims.Role != wantRole {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			ownerKey = "user:" + claims.UserHash
			ticketMaxBps = claims.MaxBps
			ticketVerified = true
			ticketExp = time.UnixMilli(claims.ExpMs).UTC()
		}
	}

	status := s.sessions.bindWithProof(hdr.SessionTag, mode, role, secret, hasSlotProof, slotPK, ep, ownerKey, ticketMaxBps, ticketVerified, ticketExp, now)
	s.sendBindAck(ep, hdr.SessionTag, status, role)
}

func (s *RelayServer) handleForward(ep relayEndpoint, hdr wire.Header, raw []byte, now time.Time) {
	dst, found, rateDropped := s.sessions.resolveForward(hdr.SessionTag, ep, len(raw), now)
	if !found {
		s.droppedUnauth.Add(1)
		return
	}
	if rateDropped {
		s.droppedRateLimit.Add(1)
		return
	}
	if s.globalLimiter != nil && !s.globalLimiter.AllowN(now, len(raw)) {
		s.droppedRateLimit.Add(1)
		return
	}
	if dst == nil {
		return
	}
	if dst.sendFrame(raw) {
		s.forwardedFrames.Add(1)
		s.forwardedBusinessBytes.Add(uint64(len(raw)))
	} else {
		s.droppedRateLimit.Add(1)
	}
}
