package relay

import (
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

	MinBindInitFrameBytes = 128
	BindInitPayloadMin    = 96
	BindCookiePayloadLen  = 54
	BindProofPublicLen    = 70
	BindProofPrivateMin   = 72
	BindAckPayloadLen     = 4
	BindCookieTTLSec      = 30
)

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

func (st *sessionTable) matchesBoundSlot(tag [16]byte, mode, role byte, secret [16]byte) (string, int64, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.sessions[tag]
	if s == nil || s.mode != mode {
		return "", 0, false
	}
	var slot *relaySlot
	if role == RoleController {
		slot = &s.controller
	} else {
		slot = &s.host
	}
	if !slot.bound || subtle.ConstantTimeCompare(slot.secret[:], secret[:]) != 1 {
		return "", 0, false
	}
	return slot.ownerKey, s.maxBps, true
}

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
	st.mu.Lock()
	defer st.mu.Unlock()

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
			limiter:      NewTokenBucket(effectiveBps/8, 0, now),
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

	if slot.bound && subtle.ConstantTimeCompare(slot.secret[:], secret[:]) != 1 {
		return AckRoleTaken
	}

	if !slot.bound {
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
	slot.endpoint = ep
	s.lastActiveAt = now
	if s.controller.bound && s.host.bound {
		s.established = true
	}
	if ticketMaxBps > 0 && (s.maxBps <= 0 || ticketMaxBps < s.maxBps) {
		s.maxBps = ticketMaxBps
		s.limiter = NewTokenBucket(ticketMaxBps/8, 0, now)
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
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, s := range st.sessions {
		if s.controller.bound && s.controller.endpoint != nil && s.controller.endpoint.sameAs(ep) {
			s.controller.endpoint = nil
		}
		if s.host.bound && s.host.endpoint != nil && s.host.endpoint.sameAs(ep) {
			s.host.endpoint = nil
		}
	}
}
