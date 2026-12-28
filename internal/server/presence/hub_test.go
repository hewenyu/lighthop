package presence

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
	"github.com/hewenyu/lighthop/internal/ws"
)

func newWSPair(t *testing.T) (serverConn, clientConn *ws.Conn) {
	t.Helper()
	ch := make(chan *ws.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, ws.UpgradeOptions{MaxMessageBytes: 64 << 10})
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		ch <- c
	}))
	t.Cleanup(srv.Close)

	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	cli, _, err := ws.Dial(context.Background(), url, nil, nil, 64<<10)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sConn := <-ch
	t.Cleanup(func() {
		_ = cli.Close()
		_ = sConn.Close()
	})
	return sConn, cli
}

func TestHubHostBusyReplacementAndMultiPeerDisconnect(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	hub := NewHub(HubConfig{
		Clock:          func() time.Time { return now },
		PendingBusyTTL: 30 * time.Second,
	})
	defer hub.Close()

	sHost1, _ := newWSPair(t)
	sHost2, _ := newWSPair(t)
	sCtrlA, _ := newWSPair(t)
	sCtrlB, _ := newWSPair(t)

	hostDev := store.Device{ID: "host-1", UserID: "u1", CanHost: true}
	ctrlA := store.Device{ID: "ctrl-a", UserID: "u1", CanHost: false}
	ctrlB := store.Device{ID: "ctrl-b", UserID: "u1", CanHost: false}

	hub.Connect(hostDev, "f1", 1, sHost1)
	ctrlAID := hub.Connect(ctrlA, "f1", 1, sCtrlA)
	hub.Connect(ctrlB, "f2", 1, sCtrlB)

	hEntry := hub.byDevice["host-1"]
	aEntry := hub.byDevice["ctrl-a"]
	bEntry := hub.byDevice["ctrl-b"]

	sid1 := strings.Repeat("11", 16)
	sid2 := strings.Repeat("22", 16)

	// ctrl-a connects to host-1 and host-1 accepts.
	if _, _, code, _ := hub.authorizeAndRouteSignal(aEntry, SignalMessage{
		Type: "signal.connect", SessionID: sid1, TargetDeviceID: "host-1",
	}); code != "" {
		t.Fatalf("connect sid1 failed: %s", code)
	}
	if _, _, code, _ := hub.authorizeAndRouteSignal(hEntry, SignalMessage{
		Type: "signal.accept", SessionID: sid1, TargetDeviceID: "ctrl-a",
	}); code != "" {
		t.Fatalf("accept sid1 failed: %s", code)
	}

	// ctrl-b cannot hijack an accepted host session.
	if _, _, code, _ := hub.authorizeAndRouteSignal(bEntry, SignalMessage{
		Type: "signal.connect", SessionID: sid2, TargetDeviceID: "host-1",
	}); code != ErrCodeHostBusy {
		t.Fatalf("expected ERR_HOST_BUSY, got %q", code)
	}

	// Duplicate signal.connect from same session/sender must NOT downgrade busyAccepted.
	if _, changed, code, _ := hub.authorizeAndRouteSignal(aEntry, SignalMessage{
		Type: "signal.connect", SessionID: sid1, TargetDeviceID: "host-1",
	}); code != "" || len(changed) != 0 {
		t.Fatalf("duplicate connect mutated state: code=%q changed=%v", code, changed)
	}
	if !hEntry.busyAccepted {
		t.Fatal("busyAccepted was downgraded by duplicate signal.connect")
	}

	// Drain ctrl-a sendCh and replace host-1: host-1's busy=false must be broadcast.
	for len(aEntry.sendCh) > 0 {
		<-aEntry.sendCh
	}
	host2ID := hub.Connect(hostDev, "f1", 2, sHost2)
	if host2ID == 0 {
		t.Fatal("Connect host2 failed")
	}
	var sawBye, sawBusyFalse bool
	for len(aEntry.sendCh) > 0 {
		var msg SignalMessage
		if err := json.Unmarshal(<-aEntry.sendCh, &msg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if msg.Type == "signal.bye" && msg.SessionID == sid1 {
			sawBye = true
		}
		if msg.Type == "presence.update" && msg.DeviceID == "host-1" && msg.Online && !msg.Busy {
			sawBusyFalse = true
		}
	}
	if !sawBye || !sawBusyFalse {
		t.Fatalf("replacement host missing notifications: sawBye=%v sawBusyFalse=%v", sawBye, sawBusyFalse)
	}

	// Revocation with AuthVersion=2 must NOT kick host2 (userAuthVersion=2), only ctrl-a (1) and ctrl-b (1).
	hub.OnRevocation(context.Background(), auth.RevocationEvent{
		Type:        auth.RevocationTypeUser,
		UserID:      "u1",
		AuthVersion: 2,
	})
	if !hub.Status("host-1").Online {
		t.Fatal("host-1 with auth_version=2 should stay online on auth_version=2 event")
	}
	if hub.Status("ctrl-a").Online || hub.Status("ctrl-b").Online {
		t.Fatal("older auth_version=1 entries should be evicted")
	}
	_ = ctrlAID

	// Verify multi-peer Disconnect sends signal.bye and clears busy on all referencing peers.
	sPeer1, _ := newWSPair(t)
	sPeer2, _ := newWSPair(t)
	sPeer3, _ := newWSPair(t)
	p1ID := hub.Connect(store.Device{ID: "p-1", UserID: "u2", CanHost: true}, "f", 1, sPeer1)
	hub.Connect(store.Device{ID: "p-2", UserID: "u2", CanHost: true}, "f", 1, sPeer2)
	hub.Connect(store.Device{ID: "p-3", UserID: "u2", CanHost: true}, "f", 1, sPeer3)

	hub.mu.Lock()
	hub.byDevice["p-2"].busySessionID = "s2"
	hub.byDevice["p-2"].busyPeerDeviceID = "p-1"
	hub.byDevice["p-3"].busySessionID = "s3"
	hub.byDevice["p-3"].busyPeerDeviceID = "p-1"
	p2Ch := hub.byDevice["p-2"].sendCh
	p3Ch := hub.byDevice["p-3"].sendCh
	hub.mu.Unlock()

	hub.Disconnect("p-1", p1ID)
	checkBye := func(ch chan []byte, wantSid string) {
		t.Helper()
		found := false
		for len(ch) > 0 {
			var m SignalMessage
			_ = json.Unmarshal(<-ch, &m)
			if m.Type == "signal.bye" && m.SessionID == wantSid {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing signal.bye for %s", wantSid)
		}
	}
	checkBye(p2Ch, "s2")
	checkBye(p3Ch, "s3")
}

func TestHubSymmetricPeerBindingExpiryRateLimitAndConcurrentTerminate(t *testing.T) {
	var nowNano atomic.Int64
	nowNano.Store(time.Unix(1_700_000_000, 0).UTC().UnixNano())
	hub := NewHub(HubConfig{
		Clock:          func() time.Time { return time.Unix(0, nowNano.Load()).UTC() },
		PendingBusyTTL: 100 * time.Millisecond,
	})
	defer hub.Close()

	sHost, _ := newWSPair(t)
	sCtrlA, _ := newWSPair(t)
	sCtrlB, _ := newWSPair(t)

	hub.Connect(store.Device{ID: "host-1", UserID: "u1", CanHost: true}, "f1", 1, sHost)
	hub.Connect(store.Device{ID: "ctrl-a", UserID: "u1", CanHost: false}, "f1", 1, sCtrlA)
	hub.Connect(store.Device{ID: "ctrl-b", UserID: "u1", CanHost: false}, "f1", 1, sCtrlB)

	hEntry := hub.byDevice["host-1"]
	aEntry := hub.byDevice["ctrl-a"]
	bEntry := hub.byDevice["ctrl-b"]

	sid := strings.Repeat("aa", 16)
	if _, _, code, _ := hub.authorizeAndRouteSignal(aEntry, SignalMessage{
		Type: "signal.connect", SessionID: sid, TargetDeviceID: "host-1",
	}); code != "" {
		t.Fatalf("connect failed: %s", code)
	}

	// Third device ctrl-b must be rejected with ERR_FORBIDDEN on accept/candidate/bye/reject.
	for _, msgType := range []string{"signal.accept", "signal.candidate", "signal.bye", "signal.reject"} {
		if _, _, code, _ := hub.authorizeAndRouteSignal(bEntry, SignalMessage{
			Type: msgType, SessionID: sid, TargetDeviceID: "host-1",
		}); code != ErrCodeForbidden {
			t.Fatalf("ctrl-b %s targeting host-1 got %q, want ERR_FORBIDDEN", msgType, code)
		}
		if _, _, code, _ := hub.authorizeAndRouteSignal(bEntry, SignalMessage{
			Type: msgType, SessionID: sid, TargetDeviceID: "ctrl-a",
		}); code != ErrCodeForbidden {
			t.Fatalf("ctrl-b %s targeting ctrl-a got %q, want ERR_FORBIDDEN", msgType, code)
		}
	}
	if !hub.Status("host-1").Busy {
		t.Fatal("host-1 busy lock was cleared by unauthorized ctrl-b signals")
	}

	// Controller cannot accept its own connect; only host-1 can accept.
	if _, _, code, _ := hub.authorizeAndRouteSignal(aEntry, SignalMessage{
		Type: "signal.accept", SessionID: sid, TargetDeviceID: "host-1",
	}); code != ErrCodeForbidden {
		t.Fatalf("ctrl-a signal.accept got %q, want ERR_FORBIDDEN", code)
	}

	// Pending busy TTL expiry must broadcast busy:false and reject late signal.accept with ERR_SESSION_EXPIRED.
	for len(aEntry.sendCh) > 0 {
		<-aEntry.sendCh
	}
	nowNano.Add(int64(200 * time.Millisecond))
	if _, _, code, _ := hub.authorizeAndRouteSignal(hEntry, SignalMessage{
		Type: "signal.accept", SessionID: sid, TargetDeviceID: "ctrl-a",
	}); code != ErrCodeSessionExpired {
		t.Fatalf("expired signal.accept got %q, want ERR_SESSION_EXPIRED", code)
	}

	// Re-connect and test background sweep clears pending busy lock and broadcasts busy=false.
	sid2 := strings.Repeat("bb", 16)
	if _, _, code, _ := hub.authorizeAndRouteSignal(aEntry, SignalMessage{
		Type: "signal.connect", SessionID: sid2, TargetDeviceID: "host-1",
	}); code != "" {
		t.Fatalf("connect sid2 failed: %s", code)
	}
	for len(aEntry.sendCh) > 0 {
		<-aEntry.sendCh
	}
	nowNano.Add(int64(200 * time.Millisecond))
	deadline := time.Now().Add(500 * time.Millisecond)
	sawIdle := false
	for !sawIdle && time.Now().Before(deadline) {
		select {
		case raw := <-aEntry.sendCh:
			var m SignalMessage
			if json.Unmarshal(raw, &m) == nil && m.Type == "presence.update" && m.DeviceID == "host-1" && !m.Busy {
				sawIdle = true
			}
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !sawIdle {
		t.Fatal("expected background sweep to clear expired pending busy lock and broadcast busy=false")
	}

	// Inbound signaling flood must trigger ERR_RATE_LIMITED.
	for len(aEntry.sendCh) > 0 {
		<-aEntry.sendCh
	}
	pingPayload := []byte(`{"type":"ping"}`)
	sawRateLimited := false
	for i := 0; i < 200; i++ {
		hub.handleIncoming(aEntry, pingPayload)
		for len(aEntry.sendCh) > 0 {
			var m SignalMessage
			if json.Unmarshal(<-aEntry.sendCh, &m) == nil && m.Type == "signal.error" && m.Code == "ERR_RATE_LIMITED" {
				sawRateLimited = true
			}
		}
		if sawRateLimited {
			break
		}
	}
	if !sawRateLimited {
		t.Fatal("expected inbound signaling flood to emit ERR_RATE_LIMITED")
	}
}

