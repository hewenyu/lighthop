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

	ErrCodeSelfConnect     = "ERR_SELF_CONNECT"
	ErrCodeForbidden       = "ERR_FORBIDDEN"
	ErrCodeDeviceOffline   = "ERR_DEVICE_OFFLINE"
	ErrCodeUnsupportedRole = "ERR_UNSUPPORTED_ROLE"
	ErrCodeHostBusy        = "ERR_HOST_BUSY"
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
}

type byeNotification struct {
	peer   *connEntry
	sessID string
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

	nextConnID atomic.Uint64
	bgWg       sync.WaitGroup

	mu       sync.RWMutex
	byDevice map[string]*connEntry
	byUser   map[string]map[string]*connEntry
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
	return &Hub{
		store:                 cfg.Store,
		logger:                cfg.Logger,
		clock:                 clock,
		writeTimeout:          writeTimeout,
		pingInterval:          pingInterval,
		pongTimeout:           pongTimeout,
		lastSeenStep:          lastSeenStep,
		pendingBusyTTL:        pendingBusyTTL,
		sessionVerifyInterval: verifyInterval,
		byDevice:              make(map[string]*connEntry),
		byUser:                make(map[string]map[string]*connEntry),
	}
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
						replacedClearedHost = appendUniqueString(replacedClearedHost, clearedSeen, peer.deviceID)
					}
				}
			}
			for _, peer := range userSet {
				if peer != prev && peer.busySessionID != "" && peer.busyPeerDeviceID == device.ID {
					sid := peer.busySessionID
					peer.busySessionID = ""
					peer.busyPeerDeviceID = ""
					peer.busyAccepted = false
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

// Disconnect performs Compare-And-Delete by connID so delayed closes from replaced sockets never mark an active device offline.
func (h *Hub) Disconnect(deviceID string, connID uint64) {
	if connID == 0 {
		return
	}
	var (
		removed      *connEntry
		userID       string
		byePeers     []byeNotification
		clearedHosts []string
		notifyPeers  []*connEntry
	)
	clearedSeen := make(map[string]struct{})
	byeSeen := make(map[string]struct{})

	h.mu.Lock()
	cur := h.byDevice[deviceID]
	if cur == nil || cur.connID != connID {
		h.mu.Unlock()
		return
	}
	removed = cur
	userID = cur.userID
	delete(h.byDevice, deviceID)
	if userSet := h.byUser[cur.userID]; userSet != nil {
		if userSet[deviceID] == cur {
			delete(userSet, deviceID)
		}
		if cur.busySessionID != "" && cur.busyPeerDeviceID != "" {
			if peer := userSet[cur.busyPeerDeviceID]; peer != nil {
				key := peer.deviceID + "\x00" + cur.busySessionID
				if _, ok := byeSeen[key]; !ok {
					byeSeen[key] = struct{}{}
					byePeers = append(byePeers, byeNotification{peer: peer, sessID: cur.busySessionID})
				}
				if peer.busySessionID == cur.busySessionID {
					peer.busySessionID = ""
					peer.busyPeerDeviceID = ""
					peer.busyAccepted = false
					clearedHosts = appendUniqueString(clearedHosts, clearedSeen, peer.deviceID)
				}
			}
		}
		for _, peer := range userSet {
			if peer.busySessionID != "" && peer.busyPeerDeviceID == deviceID {
				sid := peer.busySessionID
				peer.busySessionID = ""
				peer.busyPeerDeviceID = ""
				peer.busyAccepted = false
				key := peer.deviceID + "\x00" + sid
				if _, ok := byeSeen[key]; !ok {
					byeSeen[key] = struct{}{}
					byePeers = append(byePeers, byeNotification{peer: peer, sessID: sid})
				}
				clearedHosts = appendUniqueString(clearedHosts, clearedSeen, peer.deviceID)
			}
			notifyPeers = append(notifyPeers, peer)
		}
		if len(userSet) == 0 {
			delete(h.byUser, cur.userID)
		}
	}
	h.mu.Unlock()

	removed.closeConn()
	for _, bp := range byePeers {
		h.sendJSON(bp.peer, SignalMessage{
			Type:         "signal.bye",
			SessionID:    bp.sessID,
			FromDeviceID: deviceID,
			Reason:       "peer_disconnected",
		})
	}
	for _, hostID := range clearedHosts {
		h.broadcastBusyUpdate(userID, hostID, false)
	}
	if len(notifyPeers) > 0 {
		h.broadcastPresence(notifyPeers, deviceID, false, false)
	}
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

	var verifyCh <-chan time.Time
	var verifyTicker *time.Ticker
	if h.store != nil {
		verifyTicker = time.NewTicker(h.sessionVerifyInterval)
		defer verifyTicker.Stop()
		verifyCh = verifyTicker.C
	}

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
		case <-verifyCh:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			active, err := h.store.IsPresenceSessionActive(
				ctx, entry.userID, entry.familyID, entry.deviceID, entry.userAuthVersion, h.clock().UnixMilli(),
			)
			cancel()
			if err == nil && !active {
				raw, _ := json.Marshal(SignalMessage{Type: "session.terminated", Reason: "revoked"})
				_ = entry.conn.WriteMessageTimeout(ws.OpcodeText, raw, time.Second)
				entry.closeConn()
				return
			}
		}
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
		busyChanged = append(busyChanged, target.deviceID)

	case "signal.accept":
		if sender.busySessionID == msg.SessionID && sender.busyPeerDeviceID == target.deviceID {
			sender.busyAccepted = true
		}

	case "signal.bye", "signal.reject":
		if target.busySessionID == msg.SessionID {
			target.busySessionID = ""
			target.busyPeerDeviceID = ""
			target.busyAccepted = false
			busyChanged = append(busyChanged, target.deviceID)
		}
		if sender.busySessionID == msg.SessionID {
			sender.busySessionID = ""
			sender.busyPeerDeviceID = ""
			sender.busyAccepted = false
			if sender.deviceID != target.deviceID {
				busyChanged = append(busyChanged, sender.deviceID)
			}
		}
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
	raw, _ := json.Marshal(SignalMessage{Type: "session.terminated", Reason: reason})
	for _, entry := range victims {
		_ = entry.conn.WriteMessageTimeout(ws.OpcodeText, raw, time.Second)
		entry.closeConn()
		h.Disconnect(entry.deviceID, entry.connID)
	}
}

func (h *Hub) Close() {
	var all []*connEntry
	h.mu.Lock()
	h.closed = true
	for _, entry := range h.byDevice {
		all = append(all, entry)
	}
	h.byDevice = make(map[string]*connEntry)
	h.byUser = make(map[string]map[string]*connEntry)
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
