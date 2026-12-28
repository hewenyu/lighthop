package relay

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	BindModePublic  byte = 1
	BindModePrivate byte = 2

	RoleController byte = 1
	RoleHost       byte = 2

	AckOK            byte = 0
	AckBadCookie     byte = 1
	AckBadTicket     byte = 2
	AckRoleTaken     byte = 3
	AckQuotaExceeded byte = 4
	AckModeDisabled  byte = 5

	MinBindInitFrameBytes    = 128
	BindInitPayloadMin       = 96
	BindCookiePayloadLen     = 54
	BindProofPublicLen       = 70
	BindProofSlotProofLen    = ed25519.PublicKeySize + ed25519.SignatureSize
	BindProofPublicSignedLen = BindProofPublicLen + BindProofSlotProofLen
	BindProofPrivateMin      = 72
	BindAckPayloadLen        = 4
	BindCookieTTLSec         = 30

	slotPKDomain              = "lh-slot-pk-v1\x00"
	bindProofDomain           = "lh-bind-proof-v1\x00"
	defaultPrivateRebindGrace = 10 * time.Minute
)

func deriveSlotSecret(pub ed25519.PublicKey) [16]byte {
	h := sha256.New()
	h.Write([]byte(slotPKDomain))
	h.Write(pub)
	var out [16]byte
	copy(out[:], h.Sum(nil)[:16])
	return out
}

// verifySlotProof checks slot_secret = SHA256("lh-slot-pk-v1\x00" || slot_pk)[0:16] and
// Ed25519 signature over "lh-bind-proof-v1\x00" || session_tag(16B) || base_payload(70B).
func verifySlotProof(tag [16]byte, base70 []byte, secret [16]byte, proof96 []byte) ([ed25519.PublicKeySize]byte, bool) {
	var pk [ed25519.PublicKeySize]byte
	if len(base70) != BindProofPublicLen || len(proof96) != BindProofSlotProofLen {
		return pk, false
	}
	copy(pk[:], proof96[:ed25519.PublicKeySize])
	wantSecret := deriveSlotSecret(ed25519.PublicKey(pk[:]))
	if subtle.ConstantTimeCompare(secret[:], wantSecret[:]) != 1 {
		return pk, false
	}
	var msg [len(bindProofDomain) + 16 + BindProofPublicLen]byte
	n := copy(msg[:], bindProofDomain)
	n += copy(msg[n:], tag[:])
	copy(msg[n:], base70)
	if !ed25519.Verify(ed25519.PublicKey(pk[:]), msg[:], proof96[ed25519.PublicKeySize:]) {
		return pk, false
	}
	return pk, true
}

type relayEndpoint interface {
	sendFrame(raw []byte) bool
	isWSS() bool
	udpAddr() netip.AddrPort
	sameAs(other relayEndpoint) bool
}

type udpEndpoint struct {
	addr netip.AddrPort
	send func(addr netip.AddrPort, raw []byte) bool
}

func (u *udpEndpoint) sendFrame(raw []byte) bool { return u.send(u.addr, raw) }
func (u *udpEndpoint) isWSS() bool               { return false }
func (u *udpEndpoint) udpAddr() netip.AddrPort   { return u.addr }
func (u *udpEndpoint) sameAs(other relayEndpoint) bool {
	o, ok := other.(*udpEndpoint)
	return ok && o.addr == u.addr
}

type relaySlot struct {
	bound        bool
	secret       [16]byte
	hasPubkey    bool
	pubkey       [ed25519.PublicKeySize]byte
	ticketExp    time.Time
	endpoint     relayEndpoint
	ownerKey     string
	ownerCharged bool
}

type sessionState struct {
	tag          [16]byte
	mode         byte
	controller   relaySlot
	host         relaySlot
	createdAt    time.Time
	lastActiveAt time.Time
	established  bool
	ownerKey     string
	maxBps       int64
	limiter      *TokenBucket
}

func computeBindCookie(secret [32]byte, clientAddr netip.AddrPort, tag [16]byte, mode, role byte, nonce [16]byte, tsSec uint32) [32]byte {
	mac := hmac.New(sha256.New, secret[:])
	ipBytes := clientAddr.Addr().Unmap().As16()
	mac.Write(ipBytes[:])
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], clientAddr.Port())
	mac.Write(portBuf[:])
	mac.Write(tag[:])
	mac.Write([]byte{mode, role})
	mac.Write(nonce[:])
	var tsBuf [4]byte
	binary.BigEndian.PutUint32(tsBuf[:], tsSec)
	mac.Write(tsBuf[:])
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func encodeBindAckPayload(status, role byte) []byte {
	return []byte{status, role, 0, 0}
}

type sessionTable struct {
	mu                  sync.Mutex
	sessions            map[[16]byte]*sessionState
	ownerCounts         map[string]int
	maxSessions         int
	maxSessionsPerOwner int
	halfOpenTimeout     time.Duration
	idleTimeout         time.Duration
	privateRebindGrace  time.Duration
	defaultSessionBps   int64
}

func newSessionTable(maxSessions, maxPerOwner int, halfOpen, idle time.Duration, defaultSessionBps int64) *sessionTable {
	return &sessionTable{
		sessions:            make(map[[16]byte]*sessionState),
		ownerCounts:         make(map[string]int),
		maxSessions:         maxSessions,
		maxSessionsPerOwner: maxPerOwner,
		halfOpenTimeout:     halfOpen,
		idleTimeout:         idle,
		privateRebindGrace:  defaultPrivateRebindGrace,
		defaultSessionBps:   defaultSessionBps,
	}
}

func (st *sessionTable) count() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.sessions)
}

func (st *sessionTable) decOwnerCountLocked(key string) {
	if key == "" {
		return
	}
	if st.ownerCounts[key] <= 1 {
		delete(st.ownerCounts, key)
	} else {
		st.ownerCounts[key]--
	}
}

func (st *sessionTable) matchesBoundSlot(tag [16]byte, mode, role byte, secret [16]byte, now time.Time) (string, int64, time.Time, bool, bool) {
	if secret == ([16]byte{}) {
		return "", 0, time.Time{}, false, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.sessions[tag]
	if s == nil || s.mode != mode {
		return "", 0, time.Time{}, false, false
	}
	var slot *relaySlot
	if role == RoleController {
		slot = &s.controller
	} else {
		slot = &s.host
	}
	if !slot.bound || subtle.ConstantTimeCompare(slot.secret[:], secret[:]) != 1 {
		return "", 0, time.Time{}, false, false
	}
	withinGrace := mode != BindModePrivate || slot.ticketExp.IsZero() || !now.After(slot.ticketExp.Add(st.privateRebindGrace))
	return slot.ownerKey, s.maxBps, slot.ticketExp, withinGrace, true
}

// Lock order: sessionTable.mu -> wssEndpoint.bindMu.
func (st *sessionTable) bind(
	tag [16]byte,
	mode byte,
	role byte,
	secret [16]byte,
	ep relayEndpoint,
	ownerKey string,
	ticketMaxBps int64,
	now time.Time,
) byte {
	return st.bindWithProof(tag, mode, role, secret, false, [ed25519.PublicKeySize]byte{}, ep, ownerKey, ticketMaxBps, false, time.Time{}, now)
}

func (st *sessionTable) bindWithProof(
	tag [16]byte,
	mode byte,
	role byte,
	secret [16]byte,
	hasSlotProof bool,
	slotPK [ed25519.PublicKeySize]byte,
	ep relayEndpoint,
	ownerKey string,
	ticketMaxBps int64,
	ticketVerified bool,
	ticketExp time.Time,
	now time.Time,
) byte {
	if secret == ([16]byte{}) {
		return AckBadCookie
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	if wep, ok := ep.(*wssEndpoint); ok {
		if oldTag, oldRole, wasBound := wep.binding(); wasBound && (oldTag != tag || oldRole != role) {
			if old := st.sessions[oldTag]; old != nil {
				oldSlot := &old.host
				if oldRole == RoleController {
					oldSlot = &old.controller
				}
				if oldSlot.bound && oldSlot.endpoint != nil && oldSlot.endpoint.sameAs(wep) {
					return AckRoleTaken
				}
			}
		}
	}

	s := st.sessions[tag]
	if s == nil {
		if len(st.sessions) >= st.maxSessions {
			return AckQuotaExceeded
		}
		if st.maxSessionsPerOwner > 0 && st.ownerCounts[ownerKey] >= st.maxSessionsPerOwner {
			return AckQuotaExceeded
		}
		effectiveBps := st.defaultSessionBps
		if ticketMaxBps > 0 && (effectiveBps <= 0 || ticketMaxBps < effectiveBps) {
			effectiveBps = ticketMaxBps
		}
		s = &sessionState{
			tag:          tag,
			mode:         mode,
			createdAt:    now,
			lastActiveAt: now,
			ownerKey:     ownerKey,
			maxBps:       effectiveBps,
			limiter:      NewTokenBucket(bpsToBytesPerSec(effectiveBps), 0, now),
		}
		st.sessions[tag] = s
		st.ownerCounts[ownerKey]++
	} else if s.mode != mode {
		return AckModeDisabled
	}

	if mode == BindModePrivate && subtle.ConstantTimeCompare([]byte(s.ownerKey), []byte(ownerKey)) != 1 {
		return AckRoleTaken
	}

	var slot *relaySlot
	if role == RoleController {
		slot = &s.controller
	} else {
		slot = &s.host
	}

	wasBound := slot.bound
	if wasBound && subtle.ConstantTimeCompare(slot.secret[:], secret[:]) != 1 {
		return AckRoleTaken
	}
	if wasBound && slot.hasPubkey {
		if !hasSlotProof || subtle.ConstantTimeCompare(slot.pubkey[:], slotPK[:]) != 1 {
			return AckRoleTaken
		}
	}

	if !wasBound {
		if mode == BindModePublic && ownerKey != s.ownerKey {
			if st.maxSessionsPerOwner > 0 && st.ownerCounts[ownerKey] >= st.maxSessionsPerOwner {
				return AckQuotaExceeded
			}
			st.ownerCounts[ownerKey]++
			slot.ownerCharged = true
		}
		slot.ownerKey = ownerKey
	}

	slot.bound = true
	slot.secret = secret
	if hasSlotProof && !slot.hasPubkey {
		slot.hasPubkey = true
		slot.pubkey = slotPK
	}
	if ticketVerified && !ticketExp.IsZero() {
		slot.ticketExp = ticketExp
	}
	slot.endpoint = ep
	if wep, ok := ep.(*wssEndpoint); ok {
		wep.setBinding(tag, role)
	}
	// Do not extend session inactivity on a private post-expiry grace rebind without a fresh ticket.
	if !wasBound || mode == BindModePublic || ticketVerified || slot.ticketExp.IsZero() || !now.After(slot.ticketExp) {
		s.lastActiveAt = now
	}
	if s.controller.bound && s.host.bound {
		s.established = true
	}
	if ticketMaxBps > 0 && (s.maxBps <= 0 || ticketMaxBps < s.maxBps) {
		s.maxBps = ticketMaxBps
		s.limiter = NewTokenBucket(bpsToBytesPerSec(ticketMaxBps), 0, now)
	}
	return AckOK
}

func (st *sessionTable) resolveForward(tag [16]byte, from relayEndpoint, rawLen int, now time.Time) (relayEndpoint, bool, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()

	s := st.sessions[tag]
	if s == nil || !s.controller.bound || !s.host.bound {
		return nil, false, false
	}

	var dst relayEndpoint
	switch {
	case s.controller.endpoint != nil && s.controller.endpoint.sameAs(from):
		dst = s.host.endpoint
	case s.host.endpoint != nil && s.host.endpoint.sameAs(from):
		dst = s.controller.endpoint
	default:
		return nil, false, false
	}
	if dst == nil {
		return nil, false, false
	}

	s.lastActiveAt = now
	if s.limiter != nil && !s.limiter.AllowN(now, rawLen) {
		return nil, true, true
	}
	return dst, true, false
}

func (st *sessionTable) reap(now time.Time) int {
	st.mu.Lock()
	defer st.mu.Unlock()

	removed := 0
	for tag, s := range st.sessions {
		var expired bool
		if s.established {
			expired = now.Sub(s.lastActiveAt) >= st.idleTimeout
		} else {
			expired = now.Sub(s.lastActiveAt) >= st.halfOpenTimeout
		}
		if expired {
			delete(st.sessions, tag)
			st.decOwnerCountLocked(s.ownerKey)
			if s.controller.ownerCharged {
				st.decOwnerCountLocked(s.controller.ownerKey)
			}
			if s.host.ownerCharged {
				st.decOwnerCountLocked(s.host.ownerKey)
			}
			removed++
		}
	}
	return removed
}

func (st *sessionTable) detachEndpoint(ep relayEndpoint) {
	wep, ok := ep.(*wssEndpoint)
	if !ok {
		return
	}
	tag, role, bound := wep.clearBinding()
	if !bound {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.sessions[tag]
	if s == nil {
		return
	}
	slot := &s.host
	if role == RoleController {
		slot = &s.controller
	}
	if slot.bound && slot.endpoint != nil && slot.endpoint.sameAs(ep) {
		slot.endpoint = nil
	}
}
