// Package presence manages authenticated WebSocket device presence with CAS connection replacement and same-user signaling.
package presence

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
	"github.com/hewenyu/lighthop/internal/ticket"
	"github.com/hewenyu/lighthop/internal/ws"
)

const (
	DefaultSendQueueCap          = 128
	DefaultWriteTimeout          = 5 * time.Second
	DefaultPingInterval          = 15 * time.Second
	DefaultPongTimeout           = 45 * time.Second
	DefaultLastSeenStep          = 30 * time.Second
	DefaultPendingBusyTTL        = 30 * time.Second
	DefaultSessionVerifyInterval = 2 * time.Second
	DefaultSignalRatePerSec      = 60
	DefaultSignalRateBurst       = 120
	maxTerminateConcurrency      = 32

	ErrCodeSelfConnect     = "ERR_SELF_CONNECT"
	ErrCodeForbidden       = "ERR_FORBIDDEN"
	ErrCodeDeviceOffline   = "ERR_DEVICE_OFFLINE"
	ErrCodeUnsupportedRole = "ERR_UNSUPPORTED_ROLE"
	ErrCodeHostBusy        = "ERR_HOST_BUSY"
	ErrCodeSessionExpired  = "ERR_SESSION_EXPIRED"
	ErrCodeRateLimited     = "ERR_RATE_LIMITED"
	ErrCodeInvalidMessage  = "ERR_INVALID_MESSAGE"
)

type DeviceStatus struct {
	Online bool
	Busy   bool
}

type SignalMessage struct {
	Type           string `json:"type"`
	SessionID      string `json:"session_id,omitempty"`
	TargetDeviceID string `json:"target_device_id,omitempty"`
	FromDeviceID   string `json:"from_device_id,omitempty"`
	FromPubKeyHex  string `json:"from_pubkey_hex,omitempty"`
	Candidate      any    `json:"candidate,omitempty"`
	Payload        string `json:"payload,omitempty"`
	RelayID        string `json:"relay_id,omitempty"`
	Code           string `json:"code,omitempty"`
	Message        string `json:"message,omitempty"`
	Reason         string `json:"reason,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	Online         bool   `json:"online,omitempty"`
	Busy           bool   `json:"busy,omitempty"`
	CanHost        *bool  `json:"can_host,omitempty"`
}

type HubConfig struct {
	Store                 *store.Store
	Logger                *slog.Logger
	Clock                 func() time.Time
	WriteTimeout          time.Duration
	PingInterval          time.Duration
	PongTimeout           time.Duration
	LastSeenStep          time.Duration
	PendingBusyTTL        time.Duration
	SessionVerifyInterval time.Duration
	SignalRatePerSec      float64
	SignalRateBurst       int
}

type sessionBinding struct {
	controllerID string
	hostID       string
}

type connEntry struct {
	connID            uint64
	userID            string
	familyID          string
	userAuthVersion   int64
	deviceID          string
	canHost           bool
	identityPubKeyHex string
	conn              *ws.Conn
	sendCh            chan []byte
	done              chan struct{}
	closeOnce         sync.Once
	lastSeenAt        time.Time

	busySessionID    string
	busyPeerDeviceID string
	busyUntil        time.Time
	busyAccepted     bool

	rateMu     sync.Mutex
	rateTokens float64
	rateLast   time.Time
}

func (e *connEntry) allowSignal(now time.Time, rate float64, burst float64) bool {
	e.rateMu.Lock()
	defer e.rateMu.Unlock()
	if elapsed := now.Sub(e.rateLast).Seconds(); elapsed > 0 {
		e.rateTokens += elapsed * rate
		if e.rateTokens > burst {
			e.rateTokens = burst
		}
		e.rateLast = now
	}
	if e.rateTokens < 1 {
		return false
	}
	e.rateTokens--
	return true
}

type byeNotification struct {
	peer   *connEntry
	sessID string
}

type detachResult struct {
	userID       string
	deviceID     string
	byePeers     []byeNotification
	clearedHosts []string
	notifyPeers  []*connEntry
}

func appendUniqueString(dst []string, seen map[string]struct{}, v string) []string {
	if _, ok := seen[v]; ok {
		return dst
	}
	seen[v] = struct{}{}
	return append(dst, v)
}

func (e *connEntry) enqueue(msg []byte) bool {
	select {
	case e.sendCh <- msg:
		return true
	default:
		return false
	}
}

func (e *connEntry) closeConn() {
	e.closeOnce.Do(func() {
		close(e.done)
		_ = e.conn.Close()
	})
}

type Hub struct {
	store                 *store.Store
	logger                *slog.Logger
	clock                 func() time.Time
	writeTimeout          time.Duration
	pingInterval          time.Duration
	pongTimeout           time.Duration
	lastSeenStep          time.Duration
	pendingBusyTTL        time.Duration
	sessionVerifyInterval time.Duration
	signalRatePerSec      float64
	signalRateBurst       float64

	nextConnID atomic.Uint64
	stopCh     chan struct{}
	bgWg       sync.WaitGroup

	mu       sync.RWMutex
	byDevice map[string]*connEntry
	byUser   map[string]map[string]*connEntry
	sessions map[string]sessionBinding
	closed   bool
}

func NewHub(cfg HubConfig) *Hub {
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}
	pingInterval := cfg.PingInterval
	if pingInterval <= 0 {
		pingInterval = DefaultPingInterval
	}
	pongTimeout := cfg.PongTimeout
	if pongTimeout <= 0 {
		pongTimeout = DefaultPongTimeout
	}
	lastSeenStep := cfg.LastSeenStep
	if lastSeenStep <= 0 {
		lastSeenStep = DefaultLastSeenStep
	}
	pendingBusyTTL := cfg.PendingBusyTTL
	if pendingBusyTTL <= 0 {
		pendingBusyTTL = DefaultPendingBusyTTL
	}
	verifyInterval := cfg.SessionVerifyInterval
	if verifyInterval <= 0 {
		verifyInterval = DefaultSessionVerifyInterval
	}
	ratePerSec := cfg.SignalRatePerSec
	if ratePerSec <= 0 {
		ratePerSec = DefaultSignalRatePerSec
	}
	rateBurst := cfg.SignalRateBurst
	if rateBurst <= 0 {
		rateBurst = DefaultSignalRateBurst
	}
	h := &Hub{
		store:                 cfg.Store,
		logger:                cfg.Logger,
		clock:                 clock,
		writeTimeout:          writeTimeout,
		pingInterval:          pingInterval,
		pongTimeout:           pongTimeout,
		lastSeenStep:          lastSeenStep,
		pendingBusyTTL:        pendingBusyTTL,
		sessionVerifyInterval: verifyInterval,
		signalRatePerSec:      ratePerSec,
		signalRateBurst:       float64(rateBurst),
		stopCh:                make(chan struct{}),
		byDevice:              make(map[string]*connEntry),
		byUser:                make(map[string]map[string]*connEntry),
		sessions:              make(map[string]sessionBinding),
	}
	sweepInterval := verifyInterval
	if halfTTL := pendingBusyTTL / 2; halfTTL < sweepInterval {
		sweepInterval = halfTTL
	}
	if sweepInterval < 10*time.Millisecond {
		sweepInterval = 10 * time.Millisecond
	}
	h.bgWg.Add(1)
	go h.sweepLoop(sweepInterval)
	return h
}

func (h *Hub) Status(deviceID string) DeviceStatus {
	now := h.clock()
	h.mu.RLock()
	entry := h.byDevice[deviceID]
	if entry == nil {
		h.mu.RUnlock()
		return DeviceStatus{}
	}
	busy := entry.busySessionID != "" && (entry.busyAccepted || now.Before(entry.busyUntil))
	h.mu.RUnlock()
	return DeviceStatus{Online: true, Busy: busy}
}

func (h *Hub) StatusMap(deviceIDs []string) map[string]DeviceStatus {
	now := h.clock()
	out := make(map[string]DeviceStatus, len(deviceIDs))
	h.mu.RLock()
	for _, id := range deviceIDs {
		entry := h.byDevice[id]
		if entry != nil {
			busy := entry.busySessionID != "" && (entry.busyAccepted || now.Before(entry.busyUntil))
			out[id] = DeviceStatus{Online: true, Busy: busy}
		}
	}
	h.mu.RUnlock()
	return out
}

func (h *Hub) UpdateDeviceCapabilities(deviceID string, canHost bool) {
	now := h.clock()
	h.mu.Lock()
	entry := h.byDevice[deviceID]
	if entry == nil || entry.canHost == canHost {
		h.mu.Unlock()
		return
	}
	entry.canHost = canHost
	busy := entry.busySessionID != "" && (entry.busyAccepted || now.Before(entry.busyUntil))
	userSet := h.byUser[entry.userID]
	peers := make([]*connEntry, 0, len(userSet))
	for _, peer := range userSet {
		peers = append(peers, peer)
	}
	h.mu.Unlock()

	raw, err := json.Marshal(SignalMessage{
		Type:     "presence.update",
		DeviceID: deviceID,
		Online:   true,
		Busy:     busy,
		CanHost:  &canHost,
	})
	if err != nil {
		return
	}
	for _, peer := range peers {
		if !peer.enqueue(raw) {
			peer.closeConn()
		}
	}
}

func (h *Hub) Connect(device store.Device, familyID string, userAuthVersion int64, conn *ws.Conn) uint64 {
	connID := h.nextConnID.Add(1)
	now := h.clock()
	entry := &connEntry{
		connID:            connID,
		userID:            device.UserID,
		familyID:          familyID,
		userAuthVersion:   userAuthVersion,
		deviceID:          device.ID,
		canHost:           device.CanHost,
		identityPubKeyHex: device.IdentityPubKeyHex,
		conn:              conn,
		sendCh:            make(chan []byte, DefaultSendQueueCap),
		done:              make(chan struct{}),
		lastSeenAt:        now,
		rateTokens:        h.signalRateBurst,
		rateLast:          now,
	}

	var (
		replaced            *connEntry
		notifyOnline        []*connEntry
		replacedByePeers    []byeNotification
		replacedClearedHost []string
		spawnTouch          bool
	)
	clearedSeen := make(map[string]struct{})

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		entry.closeConn()
		return 0
	}
	userSet := h.byUser[device.UserID]
	if prev := h.byDevice[device.ID]; prev != nil {
		replaced = prev
		if prev.busySessionID != "" {
			delete(h.sessions, prev.busySessionID)
			replacedClearedHost = appendUniqueString(replacedClearedHost, clearedSeen, device.ID)
		}
		if userSet != nil {
			if prev.busySessionID != "" && prev.busyPeerDeviceID != "" {
				if peer := userSet[prev.busyPeerDeviceID]; peer != nil && peer != prev {
					replacedByePeers = append(replacedByePeers, byeNotification{peer: peer, sessID: prev.busySessionID})
					if peer.busySessionID == prev.busySessionID {
						peer.busySessionID = ""
						peer.busyPeerDeviceID = ""
						peer.busyAccepted = false
						peer.busyUntil = time.Time{}
						replacedClearedHost = appendUniqueString(replacedClearedHost, clearedSeen, peer.deviceID)
					}
				}
			}
			for _, peer := range userSet {
				if peer != prev && peer.busySessionID != "" && peer.busyPeerDeviceID == device.ID {
					sid := peer.busySessionID
					delete(h.sessions, sid)
					peer.busySessionID = ""
					peer.busyPeerDeviceID = ""
					peer.busyAccepted = false
					peer.busyUntil = time.Time{}
					replacedByePeers = append(replacedByePeers, byeNotification{peer: peer, sessID: sid})
					replacedClearedHost = appendUniqueString(replacedClearedHost, clearedSeen, peer.deviceID)
				}
			}
		}
	}
	h.byDevice[device.ID] = entry
	if userSet == nil {
		userSet = make(map[string]*connEntry)
		h.byUser[device.UserID] = userSet
	}
	userSet[device.ID] = entry
	if replaced == nil {
		for _, peer := range userSet {
			notifyOnline = append(notifyOnline, peer)
		}
	}
	if h.store != nil {
		h.bgWg.Add(1)
		spawnTouch = true
	}
	h.mu.Unlock()

	if replaced != nil {
		go replaced.closeConn()
		for _, bp := range replacedByePeers {
			h.sendJSON(bp.peer, SignalMessage{
				Type:         "signal.bye",
				SessionID:    bp.sessID,
				FromDeviceID: device.ID,
				Reason:       "peer_reconnected",
			})
		}
		for _, hostID := range replacedClearedHost {
			h.broadcastBusyUpdate(device.UserID, hostID, false)
		}
	} else {
		h.broadcastPresence(notifyOnline, device.ID, true, false)
	}

	if spawnTouch {
		go func() {
			defer h.bgWg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = h.store.TouchDeviceLastSeen(ctx, device.ID, now.UnixMilli())
		}()
	}

	return connID
}

func (h *Hub) detachEntryLocked(cur *connEntry) detachResult {
	res := detachResult{
		userID:   cur.userID,
		deviceID: cur.deviceID,
	}
	clearedSeen := make(map[string]struct{})
	byeSeen := make(map[string]struct{})

	delete(h.byDevice, cur.deviceID)
	if cur.busySessionID != "" {
		delete(h.sessions, cur.busySessionID)
	}
	if userSet := h.byUser[cur.userID]; userSet != nil {
		if userSet[cur.deviceID] == cur {
			delete(userSet, cur.deviceID)
		}
		if cur.busySessionID != "" && cur.busyPeerDeviceID != "" {
			if peer := userSet[cur.busyPeerDeviceID]; peer != nil {
				key := peer.deviceID + "\x00" + cur.busySessionID
				if _, ok := byeSeen[key]; !ok {
					byeSeen[key] = struct{}{}
					res.byePeers = append(res.byePeers, byeNotification{peer: peer, sessID: cur.busySessionID})
				}
				if peer.busySessionID == cur.busySessionID {
					peer.busySessionID = ""
					peer.busyPeerDeviceID = ""
					peer.busyAccepted = false
					peer.busyUntil = time.Time{}
					res.clearedHosts = appendUniqueString(res.clearedHosts, clearedSeen, peer.deviceID)
				}
			}
		}
		for _, peer := range userSet {
			if peer.busySessionID != "" && peer.busyPeerDeviceID == cur.deviceID {
				sid := peer.busySessionID
				delete(h.sessions, sid)
				peer.busySessionID = ""
				peer.busyPeerDeviceID = ""
				peer.busyAccepted = false
				peer.busyUntil = time.Time{}
				key := peer.deviceID + "\x00" + sid
				if _, ok := byeSeen[key]; !ok {
					byeSeen[key] = struct{}{}
					res.byePeers = append(res.byePeers, byeNotification{peer: peer, sessID: sid})
				}
				res.clearedHosts = appendUniqueString(res.clearedHosts, clearedSeen, peer.deviceID)
			}
			res.notifyPeers = append(res.notifyPeers, peer)
		}
		if len(userSet) == 0 {
			delete(h.byUser, cur.userID)
		}
	}
	return res
}

func (h *Hub) emitDetachNotifications(res detachResult) {
	for _, bp := range res.byePeers {
		h.sendJSON(bp.peer, SignalMessage{
			Type:         "signal.bye",
			SessionID:    bp.sessID,
			FromDeviceID: res.deviceID,
			Reason:       "peer_disconnected",
		})
	}
	for _, hostID := range res.clearedHosts {
		h.broadcastBusyUpdate(res.userID, hostID, false)
	}
	if len(res.notifyPeers) > 0 {
		h.broadcastPresence(res.notifyPeers, res.deviceID, false, false)
	}
}

// Disconnect performs Compare-And-Delete by connID so delayed closes from replaced sockets never mark an active device offline.
func (h *Hub) Disconnect(deviceID string, connID uint64) {
	if connID == 0 {
		return
	}
	h.mu.Lock()
	cur := h.byDevice[deviceID]
	if cur == nil || cur.connID != connID {
		h.mu.Unlock()
		return
	}
	res := h.detachEntryLocked(cur)
	h.mu.Unlock()

	cur.closeConn()
	h.emitDetachNotifications(res)
}

func (h *Hub) ServeConn(ctx context.Context, device store.Device, sess store.AuthSession, conn *ws.Conn) {
	connID := h.Connect(device, sess.FamilyID, sess.UserAuthVersion, conn)
	if connID == 0 {
		return
	}

	h.mu.RLock()
	entry := h.byDevice[device.ID]
	h.mu.RUnlock()
	if entry == nil || entry.connID != connID {
		return
	}

	conn.SetPongHandler(func([]byte) {
		_ = conn.SetReadDeadline(time.Now().Add(h.pongTimeout))
	})
	_ = conn.SetReadDeadline(time.Now().Add(h.pongTimeout))

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		h.writeLoop(entry)
	}()

	defer func() {
		h.Disconnect(device.ID, connID)
		<-writerDone
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-entry.done:
			return
		default:
		}
		op, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(h.pongTimeout))
		h.maybeTouchLastSeen(entry)

		if op != ws.OpcodeText {
			h.sendJSON(entry, SignalMessage{Type: "signal.error", Code: ErrCodeInvalidMessage, Message: "text JSON frames required"})
			continue
		}
		h.handleIncoming(entry, payload)
	}
}

func (h *Hub) writeLoop(entry *connEntry) {
	ticker := time.NewTicker(h.pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-entry.done:
			return
		case msg := <-entry.sendCh:
			if err := entry.conn.WriteMessageTimeout(ws.OpcodeText, msg, h.writeTimeout); err != nil {
				entry.closeConn()
				return
			}
		case <-ticker.C:
			if err := entry.conn.WriteMessageTimeout(ws.OpcodePing, nil, h.writeTimeout); err != nil {
				entry.closeConn()
				return
			}
		}
	}
}

func (h *Hub) sweepLoop(interval time.Duration) {
	defer h.bgWg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.sweepOnce()
		}
	}
}

type expiredBusyItem struct {
	userID   string
	deviceID string
}

type sweepCandidate struct {
	entry *connEntry
	key   store.PresenceSessionKey
}

func (h *Hub) sweepOnce() {
	now := h.clock()
	var (
		expiredBusy []expiredBusyItem
		candidates  []sweepCandidate
	)

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	for _, entry := range h.byDevice {
		if entry.busySessionID != "" && !entry.busyAccepted && !now.Before(entry.busyUntil) {
			delete(h.sessions, entry.busySessionID)
			entry.busySessionID = ""
			entry.busyPeerDeviceID = ""
			entry.busyAccepted = false
			entry.busyUntil = time.Time{}
			expiredBusy = append(expiredBusy, expiredBusyItem{userID: entry.userID, deviceID: entry.deviceID})
		}
		if h.store != nil {
			candidates = append(candidates, sweepCandidate{
				entry: entry,
				key: store.PresenceSessionKey{
					UserID:          entry.userID,
					FamilyID:        entry.familyID,
					DeviceID:        entry.deviceID,
					UserAuthVersion: entry.userAuthVersion,
				},
			})
		}
	}
	h.mu.Unlock()

	for _, item := range expiredBusy {
		h.broadcastBusyUpdate(item.userID, item.deviceID, false)
	}

	if h.store == nil || len(candidates) == 0 {
		return
	}
	keys := make([]store.PresenceSessionKey, len(candidates))
	for i, c := range candidates {
		keys[i] = c.key
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	activeSet, err := h.store.FilterActivePresenceSessions(ctx, keys, now.UnixMilli())
	cancel()
	if err != nil {
		return
	}
	var victims []*connEntry
	for _, c := range candidates {
		if _, ok := activeSet[c.key]; !ok {
			victims = append(victims, c.entry)
		}
	}
	if len(victims) > 0 {
		h.terminateEntries(victims, "revoked")
	}
}

func (h *Hub) maybeTouchLastSeen(entry *connEntry) {
	if h.store == nil {
		return
	}
	now := h.clock()
	h.mu.Lock()
	if h.closed || now.Sub(entry.lastSeenAt) < h.lastSeenStep {
		h.mu.Unlock()
		return
	}
	entry.lastSeenAt = now
	h.bgWg.Add(1)
	h.mu.Unlock()

	go func() {
		defer h.bgWg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = h.store.TouchDeviceLastSeen(ctx, entry.deviceID, now.UnixMilli())
	}()
}

func (h *Hub) handleIncoming(sender *connEntry, payload []byte) {
	if !sender.allowSignal(h.clock(), h.signalRatePerSec, h.signalRateBurst) {
		h.sendJSON(sender, SignalMessage{Type: "signal.error", Code: ErrCodeRateLimited, Message: "signaling rate limit exceeded"})
		return
	}
	var msg SignalMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		h.sendJSON(sender, SignalMessage{Type: "signal.error", Code: ErrCodeInvalidMessage, Message: "malformed JSON"})
		return
	}

	switch msg.Type {
	case "ping":
		h.sendJSON(sender, SignalMessage{Type: "pong"})
		return
	case "signal.connect", "signal.accept", "signal.candidate", "signal.bye", "signal.reject":
	default:
		h.sendJSON(sender, SignalMessage{Type: "signal.error", SessionID: msg.SessionID, Code: ErrCodeInvalidMessage, Message: "unsupported message type"})
		return
	}

	if _, err := ticket.ParseSessionIDHex(msg.SessionID); err != nil {
		h.sendJSON(sender, SignalMessage{Type: "signal.error", SessionID: msg.SessionID, Code: ErrCodeInvalidMessage, Message: "invalid session_id"})
		return
	}
	if msg.TargetDeviceID == "" {
		h.sendJSON(sender, SignalMessage{Type: "signal.error", SessionID: msg.SessionID, Code: ErrCodeInvalidMessage, Message: "target_device_id is required"})
		return
	}
	if msg.TargetDeviceID == sender.deviceID {
		h.sendJSON(sender, SignalMessage{Type: "signal.error", SessionID: msg.SessionID, Code: ErrCodeSelfConnect, Message: "cannot connect device to itself"})
		return
	}

	target, busyChanged, errCode, errMsg := h.authorizeAndRouteSignal(sender, msg)
	if errCode != "" {
		for _, devID := range busyChanged {
			h.broadcastBusyUpdate(sender.userID, devID, false)
		}
		h.sendJSON(sender, SignalMessage{Type: "signal.error", SessionID: msg.SessionID, Code: errCode, Message: errMsg})
		return
	}

	forwarded := msg
	forwarded.FromDeviceID = sender.deviceID
	forwarded.FromPubKeyHex = sender.identityPubKeyHex
	forwarded.TargetDeviceID = target.deviceID
	h.sendJSON(target, forwarded)

	busy := msg.Type == "signal.connect"
	for _, devID := range busyChanged {
		h.broadcastBusyUpdate(sender.userID, devID, busy)
	}
}

func (h *Hub) matchesSessionPairLocked(sender, target *connEntry, sessionID string) (*connEntry, bool) {
	if b, ok := h.sessions[sessionID]; ok {
		sameOrder := (b.controllerID == sender.deviceID && b.hostID == target.deviceID) ||
			(b.hostID == sender.deviceID && b.controllerID == target.deviceID)
		if !sameOrder {
			return nil, false
		}
	}
	if target.busySessionID == sessionID && target.busyPeerDeviceID == sender.deviceID {
		return target, true
	}
	if sender.busySessionID == sessionID && sender.busyPeerDeviceID == target.deviceID {
		return sender, true
	}
	return nil, false
}

func (h *Hub) authorizeAndRouteSignal(sender *connEntry, msg SignalMessage) (*connEntry, []string, string, string) {
	now := h.clock()
	h.mu.Lock()
	defer h.mu.Unlock()

	userSet := h.byUser[sender.userID]
	target := userSet[msg.TargetDeviceID]
	if target == nil {
		if anyOther := h.byDevice[msg.TargetDeviceID]; anyOther != nil {
			return nil, nil, ErrCodeForbidden, "target device belongs to another account"
		}
		if h.store != nil {
			h.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			dev, err := h.store.GetDevice(ctx, msg.TargetDeviceID)
			cancel()
			h.mu.Lock()
			if err == nil && dev.UserID != sender.userID {
				return nil, nil, ErrCodeForbidden, "target device belongs to another account"
			}
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, nil, ErrCodeDeviceOffline, "device lookup failed"
			}
		}
		return nil, nil, ErrCodeDeviceOffline, "target device is offline"
	}

	var busyChanged []string
	switch msg.Type {
	case "signal.connect":
		if b, ok := h.sessions[msg.SessionID]; ok && (b.controllerID != sender.deviceID || b.hostID != target.deviceID) {
			return nil, nil, ErrCodeForbidden, "session_id is already bound to another peer pair"
		}
		if !target.canHost {
			return nil, nil, ErrCodeUnsupportedRole, "target device cannot act as host"
		}
		if target.busySessionID != "" && (target.busyAccepted || now.Before(target.busyUntil)) {
			if target.busySessionID != msg.SessionID || target.busyPeerDeviceID != sender.deviceID {
				return nil, nil, ErrCodeHostBusy, "target host is already in a session"
			}
		}
		if target.busySessionID == msg.SessionID && target.busyPeerDeviceID == sender.deviceID && target.busyAccepted {
			// Keep already-accepted host sessions pinned instead of downgrading to a pending TTL.
			break
		}
		target.busySessionID = msg.SessionID
		target.busyPeerDeviceID = sender.deviceID
		target.busyAccepted = false
		target.busyUntil = now.Add(h.pendingBusyTTL)
		h.sessions[msg.SessionID] = sessionBinding{controllerID: sender.deviceID, hostID: target.deviceID}
		busyChanged = append(busyChanged, target.deviceID)

	case "signal.accept":
		if b, ok := h.sessions[msg.SessionID]; ok && (b.hostID != sender.deviceID || b.controllerID != target.deviceID) {
			return nil, nil, ErrCodeForbidden, "signal.accept does not match bound session host"
		}
		if sender.busySessionID != msg.SessionID || sender.busyPeerDeviceID != target.deviceID {
			return nil, nil, ErrCodeForbidden, "signal.accept does not match active session peer"
		}
		if !sender.busyAccepted && !now.Before(sender.busyUntil) {
			sender.busySessionID = ""
			sender.busyPeerDeviceID = ""
			sender.busyAccepted = false
			sender.busyUntil = time.Time{}
			delete(h.sessions, msg.SessionID)
			busyChanged = append(busyChanged, sender.deviceID)
			return nil, busyChanged, ErrCodeSessionExpired, "session invitation expired"
		}
		sender.busyAccepted = true
		sender.busyUntil = time.Time{}

	case "signal.candidate":
		hostEntry, ok := h.matchesSessionPairLocked(sender, target, msg.SessionID)
		if !ok {
			return nil, nil, ErrCodeForbidden, "signal.candidate does not match active session peer"
		}
		if !hostEntry.busyAccepted && !now.Before(hostEntry.busyUntil) {
			hostEntry.busySessionID = ""
			hostEntry.busyPeerDeviceID = ""
			hostEntry.busyAccepted = false
			hostEntry.busyUntil = time.Time{}
			delete(h.sessions, msg.SessionID)
			busyChanged = append(busyChanged, hostEntry.deviceID)
			return nil, busyChanged, ErrCodeSessionExpired, "session invitation expired"
		}

	case "signal.bye", "signal.reject":
		if _, ok := h.matchesSessionPairLocked(sender, target, msg.SessionID); !ok {
			return nil, nil, ErrCodeForbidden, "signal does not match active session peer"
		}
		if target.busySessionID == msg.SessionID && target.busyPeerDeviceID == sender.deviceID {
			target.busySessionID = ""
			target.busyPeerDeviceID = ""
			target.busyAccepted = false
			target.busyUntil = time.Time{}
			busyChanged = append(busyChanged, target.deviceID)
		}
		if sender.busySessionID == msg.SessionID && sender.busyPeerDeviceID == target.deviceID {
			sender.busySessionID = ""
			sender.busyPeerDeviceID = ""
			sender.busyAccepted = false
			sender.busyUntil = time.Time{}
			if sender.deviceID != target.deviceID {
				busyChanged = append(busyChanged, sender.deviceID)
			}
		}
		delete(h.sessions, msg.SessionID)
	}

	return target, busyChanged, "", ""
}

func (h *Hub) OnRevocation(_ context.Context, event auth.RevocationEvent) {
	var victims []*connEntry

	h.mu.Lock()
	switch event.Type {
	case auth.RevocationTypeUser:
		userSet := h.byUser[event.UserID]
		for _, entry := range userSet {
			if event.AuthVersion > 0 && entry.userAuthVersion >= event.AuthVersion {
				continue
			}
			victims = append(victims, entry)
		}
	case auth.RevocationTypeFamily:
		userSet := h.byUser[event.UserID]
		for _, entry := range userSet {
			if entry.familyID == event.FamilyID {
				victims = append(victims, entry)
			}
		}
	}
	h.mu.Unlock()

	h.terminateEntries(victims, "revoked")
}

func (h *Hub) RevokeDevice(deviceID string) {
	h.mu.RLock()
	entry := h.byDevice[deviceID]
	h.mu.RUnlock()
	if entry != nil {
		h.terminateEntries([]*connEntry{entry}, "device_revoked")
	}
}

func (h *Hub) terminateEntries(victims []*connEntry, reason string) {
	if len(victims) == 0 {
		return
	}
	// Detach matching entries under lock before sending close frames so Status and peer routing update immediately.
	detached := make([]*connEntry, 0, len(victims))
	detachResults := make([]detachResult, 0, len(victims))
	h.mu.Lock()
	for _, entry := range victims {
		if cur := h.byDevice[entry.deviceID]; cur != nil && cur.connID == entry.connID {
			detachResults = append(detachResults, h.detachEntryLocked(cur))
			detached = append(detached, cur)
		}
	}
	h.mu.Unlock()

	for _, res := range detachResults {
		h.emitDetachNotifications(res)
	}
	if len(detached) == 0 {
		return
	}

	raw, _ := json.Marshal(SignalMessage{Type: "session.terminated", Reason: reason})
	sem := make(chan struct{}, maxTerminateConcurrency)
	var wg sync.WaitGroup
	for _, entry := range detached {
		wg.Add(1)
		sem <- struct{}{}
		go func(e *connEntry) {
			defer wg.Done()
			defer func() { <-sem }()
			_ = e.conn.WriteMessageTimeout(ws.OpcodeText, raw, time.Second)
			e.closeConn()
		}(entry)
	}
	wg.Wait()
}

func (h *Hub) Close() {
	var all []*connEntry
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.stopCh)
	}
	for _, entry := range h.byDevice {
		all = append(all, entry)
	}
	h.byDevice = make(map[string]*connEntry)
	h.byUser = make(map[string]map[string]*connEntry)
	h.sessions = make(map[string]sessionBinding)
	h.mu.Unlock()

	for _, entry := range all {
		entry.closeConn()
	}
	h.bgWg.Wait()
}

func (h *Hub) sendJSON(entry *connEntry, msg SignalMessage) {
	raw, err := json.Marshal(msg)
	if err != nil {
		return
	}
	if !entry.enqueue(raw) {
		if h.logger != nil {
			h.logger.Warn("presence send queue full; closing slow client", "device_id", entry.deviceID)
		}
		entry.closeConn()
	}
}

func (h *Hub) broadcastPresence(peers []*connEntry, deviceID string, online, busy bool) {
	raw, err := json.Marshal(SignalMessage{
		Type:     "presence.update",
		DeviceID: deviceID,
		Online:   online,
		Busy:     busy,
	})
	if err != nil {
		return
	}
	for _, peer := range peers {
		if !peer.enqueue(raw) {
			peer.closeConn()
		}
	}
}

func (h *Hub) broadcastBusyUpdate(userID, deviceID string, busy bool) {
	h.mu.RLock()
	userSet := h.byUser[userID]
	peers := make([]*connEntry, 0, len(userSet))
	for _, peer := range userSet {
		peers = append(peers, peer)
	}
	h.mu.RUnlock()
	h.broadcastPresence(peers, deviceID, true, busy)
}
