package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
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
	wssMaxConsecutiveDrops = 256
)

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
	logger   *slog.Logger
	clock    func() time.Time
	udpAddr  string
	wssAddr  string
	useWSS   bool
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
			if len(e.queue) == 0 {
				e.drops.Store(0)
			}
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

	udpConn    *net.UDPConn
	httpLn     net.Listener
	httpServer *http.Server

	wssMu    sync.Mutex
	wssConns map[*wssEndpoint]struct{}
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
		globalLimiter: NewTokenBucket(cfg.GlobalMaxBps/8, 0, clock()),
		stunLimiter:   NewIPLimiter(20, 40, 32768),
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
			err = s.httpServer.ServeTLS(s.httpLn, s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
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
	conn, err := ws.Upgrade(w, r, ws.UpgradeOptions{
		MaxMessageBytes: wire.MaxFrameBytes,
		CheckOrigin: func(req *http.Request) bool {
			return req.Header.Get("Origin") == ""
		},
	})
	if err != nil {
		return
	}
	ep := newWSSEndpoint(conn)
	s.wssMu.Lock()
	if s.stopped {
		s.wssMu.Unlock()
		ep.close()
		return
	}
	s.wssConns[ep] = struct{}{}
	s.wssMu.Unlock()
	defer func() {
		s.wssMu.Lock()
		delete(s.wssConns, ep)
		s.wssMu.Unlock()
		s.sessions.detachEndpoint(ep)
		ep.close()
	}()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		ep.writeLoop()
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		op, payload, err := conn.ReadMessage()
		if err != nil {
			break
		}
		if op != ws.OpcodeBinary {
			break
		}
		if _, err := wire.ValidateFrame(payload); err != nil {
			continue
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

	var nonce [16]byte
	copy(nonce[:], payload[2:18])
	tsSec := binary.BigEndian.Uint32(payload[18:22])
	cookie := payload[22:54]
	var secret [16]byte
	copy(secret[:], payload[54:70])

	if requireCookie {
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

	ownerKey := "ip:" + normalizeAddrKey(ep.udpAddr().Addr()).String()
	var ticketMaxBps int64

	if mode == BindModePrivate {
		// Permit NAT port/WSS rebind on an already-bound slot using its 128-bit slot_secret even after the initial ticket expires.
		if existingOwner, existingBps, ok := s.sessions.matchesBoundSlot(hdr.SessionTag, mode, role, secret); ok {
			ownerKey = existingOwner
			ticketMaxBps = existingBps
		} else {
			if len(payload) < BindProofPrivateMin {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			tLen := int(binary.BigEndian.Uint16(payload[70:72]))
			if tLen == 0 || 72+tLen != len(payload) {
				s.droppedBadTicket.Add(1)
				s.sendBindAck(ep, hdr.SessionTag, AckBadTicket, role)
				return
			}
			tok := string(payload[72:])
			claims, err := ticket.Verify(s.ticketPub, tok, s.cfg.RelayID, now)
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
		}
	}

	status := s.sessions.bind(hdr.SessionTag, mode, role, secret, ep, ownerKey, ticketMaxBps, now)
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
