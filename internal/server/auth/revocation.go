package auth

import (
	"context"
	"sync"
)

const (
	RevocationTypeUser   = "user.revoked"
	RevocationTypeFamily = "family.revoked"
)

type RevocationEvent struct {
	Type        string `json:"type"`
	UserID      string `json:"user_id"`
	FamilyID    string `json:"family_id,omitempty"`
	AuthVersion int64  `json:"auth_version,omitempty"`
}

type RevocationObserver interface {
	OnRevocation(ctx context.Context, event RevocationEvent)
}

type RevocationObserverFunc func(ctx context.Context, event RevocationEvent)

func (f RevocationObserverFunc) OnRevocation(ctx context.Context, event RevocationEvent) {
	f(ctx, event)
}

type RevocationHub struct {
	mu        sync.RWMutex
	nextID    uint64
	observers map[uint64]RevocationObserver
}

func NewRevocationHub() *RevocationHub {
	return &RevocationHub{
		observers: make(map[uint64]RevocationObserver),
	}
}

func (h *RevocationHub) Subscribe(observer RevocationObserver) func() {
	if observer == nil {
		return func() {}
	}
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	h.observers[id] = observer
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.observers, id)
		h.mu.Unlock()
	}
}

func (h *RevocationHub) Publish(ctx context.Context, event RevocationEvent) {
	if h == nil {
		return
	}
	h.mu.RLock()
	list := make([]RevocationObserver, 0, len(h.observers))
	for _, obs := range h.observers {
		list = append(list, obs)
	}
	h.mu.RUnlock()
	for _, obs := range list {
		obs.OnRevocation(ctx, event)
	}
}
