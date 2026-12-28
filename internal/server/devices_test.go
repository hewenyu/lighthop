package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/presence"
	"github.com/hewenyu/lighthop/internal/server/store"
	"github.com/hewenyu/lighthop/internal/ticket"
	"github.com/hewenyu/lighthop/internal/ws"
)

type testIdentity struct {
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	pubHex string
}

func newTestIdentity(t *testing.T) testIdentity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return testIdentity{pub: pub, priv: priv, pubHex: hex.EncodeToString(pub)}
}

func signDevicePop(id testIdentity, userID, deviceID, platform string, canHost bool, tsMs int64) string {
	msg := DevicePopMessage(userID, deviceID, platform, canHost, id.pubHex, tsMs)
	return hex.EncodeToString(ed25519.Sign(id.priv, msg))
}

func signWSPop(id testIdentity, userID, deviceID string, tsMs int64) string {
	msg := WSPopMessage(userID, deviceID, tsMs)
	return hex.EncodeToString(ed25519.Sign(id.priv, msg))
}

func startControlTestServer(t *testing.T, drv string) (*Server, string, ed25519.PublicKey) {
	t.Helper()
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatalf("rand seed: %v", err)
	}
	ticketPriv := ed25519.NewKeyFromSeed(seed[:])
	ticketPub := ticketPriv.Public().(ed25519.PublicKey)

	cfg := DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Auth.AllowRegistration = true
	cfg.TicketSigningSeedHex = hex.EncodeToString(seed[:])
	cfg.Relays = []RelayDirectoryEntry{
		{ID: "relay-priv-1", Name: "Private 1", UDPAddr: "127.0.0.1:9443", WSSURL: "wss://127.0.0.1:9443/relay/v1/ws", Mode: "private", Enabled: true, MaxBps: 5_000_000},
		{ID: "relay-disabled", Name: "Disabled", Mode: "public", Enabled: false},
	}
	if drv == store.DriverSQLite {
		cfg.Database = store.Config{Driver: store.DriverSQLite, Path: filepath.Join(t.TempDir(), "server.db")}
	} else {
		cfg.Database = store.Config{Driver: store.DriverPostgres, DSN: testPG.NewSchemaDSN(t)}
	}

	srv, err := NewServer(context.Background(), cfg, WithArgon2Params(auth.Argon2Params{Memory: 8192, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}))
	if err != nil {
		t.Fatalf("NewServer(%s): %v", drv, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return srv, "http://" + srv.Addr(), ticketPub
}

func registerAndLogin(t *testing.T, client *http.Client, baseURL, username, password string) httpTokenResp {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	code, raw := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/register", body, "")
	if code != http.StatusCreated {
		t.Fatalf("register %s: %d %s", username, code, raw)
	}
	code, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login", body, "")
	if code != http.StatusOK {
		t.Fatalf("login %s: %d %s", username, code, raw)
	}
	var tok httpTokenResp
	if err := json.Unmarshal(raw, &tok); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	return tok
}

func dialPresenceWS(t *testing.T, baseURL string, token, userID, deviceID string, id testIdentity) *ws.Conn {
	t.Helper()
	tsMs := time.Now().UTC().UnixMilli()
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("X-Lighthop-Timestamp", fmt.Sprintf("%d", tsMs))
	headers.Set("X-Lighthop-Signature", signWSPop(id, userID, deviceID, tsMs))
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/v1/ws?device_id=" + deviceID
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := ws.Dial(ctx, wsURL, headers, nil, 64<<10)
	if err != nil {
		t.Fatalf("dial WS (%s): %v", deviceID, err)
	}
	return conn
}

func readSignal(t *testing.T, conn *ws.Conn, timeout time.Duration) presence.SignalMessage {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	op, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if op != ws.OpcodeText {
		t.Fatalf("expected text frame, got %d", op)
	}
	var msg presence.SignalMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		t.Fatalf("unmarshal signal %q: %v", data, err)
	}
	return msg
}

func TestDevicePoPRegistrationSameUserACLAndTickets(t *testing.T) {
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			srv, baseURL, ticketPub := startControlTestServer(t, drv)
			client := &http.Client{Timeout: 5 * time.Second}

			alice := registerAndLogin(t, client, baseURL, "alice", "StrongPass!123")
			bob := registerAndLogin(t, client, baseURL, "bob", "StrongPass!456")

			ctrlID := newTestIdentity(t)
			hostID := newTestIdentity(t)
			bobDevID := newTestIdentity(t)
			nowMs := time.Now().UTC().UnixMilli()

			// Register Alice's controller and host.
			code, raw := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"alice-laptop","name":"Alice Laptop","platform":"macos","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					ctrlID.pubHex, nowMs, signDevicePop(ctrlID, alice.User.ID, "alice-laptop", "macos", true, nowMs)),
				alice.AccessToken)
			if code != http.StatusCreated {
				t.Fatalf("register alice-laptop: %d %s", code, raw)
			}

			code, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"alice-win","name":"Alice PC","platform":"windows","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					hostID.pubHex, nowMs, signDevicePop(hostID, alice.User.ID, "alice-win", "windows", true, nowMs)),
				alice.AccessToken)
			if code != http.StatusCreated {
				t.Fatalf("register alice-win: %d %s", code, raw)
			}

			// Negative: invalid PoP signature rejected (400).
			badID := newTestIdentity(t)
			badSig := signDevicePop(badID, alice.User.ID, "bad-dev", "linux", true, nowMs)
			code, _ = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"bad-dev","name":"Bad","platform":"linux","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					ctrlID.pubHex, nowMs, badSig),
				alice.AccessToken)
			if code != http.StatusBadRequest {
				t.Fatalf("invalid PoP status=%d, want 400", code)
			}

			// Negative: overwriting existing device_id public key rejected (409).
			attackerID := newTestIdentity(t)
			code, _ = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"alice-win","name":"Spoof","platform":"windows","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					attackerID.pubHex, nowMs, signDevicePop(attackerID, alice.User.ID, "alice-win", "windows", true, nowMs)),
				alice.AccessToken)
			if code != http.StatusConflict {
				t.Fatalf("pubkey overwrite status=%d, want 409", code)
			}

			// Negative: mobile platforms cannot register can_host=true (400).
			for _, plat := range []string{"ios", "android"} {
				mobID := newTestIdentity(t)
				code, _ = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
					fmt.Sprintf(`{"device_id":"mob-%s","name":"Phone","platform":%q,"can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
						plat, plat, mobID.pubHex, nowMs, signDevicePop(mobID, alice.User.ID, "mob-"+plat, plat, true, nowMs)),
					alice.AccessToken)
				if code != http.StatusBadRequest {
					t.Fatalf("mobile can_host=true (%s) status=%d, want 400", plat, code)
				}
			}

			// Register Bob's device.
			code, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"bob-desktop","name":"Bob PC","platform":"linux","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					bobDevID.pubHex, nowMs, signDevicePop(bobDevID, bob.User.ID, "bob-desktop", "linux", true, nowMs)),
				bob.AccessToken)
			if code != http.StatusCreated {
				t.Fatalf("register bob-desktop: %d %s", code, raw)
			}

			// Bob cannot enumerate Alice's devices.
			code, raw = httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/devices", "", bob.AccessToken)
			if code != http.StatusOK || strings.Contains(string(raw), "alice-win") {
				t.Fatalf("bob device listing leaked alice device: %d %s", code, raw)
			}

			// Relay directory only returns enabled relays.
			code, raw = httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/relays", "", alice.AccessToken)
			if code != http.StatusOK || !strings.Contains(string(raw), "relay-priv-1") || strings.Contains(string(raw), "relay-disabled") {
				t.Fatalf("unexpected relay directory: %d %s", code, raw)
			}

			// Positive: issue relay ticket for Alice's pair.
			sessID := "0102030405060708090a0b0c0d0e0f11"
			code, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/relays/tickets",
				fmt.Sprintf(`{"relay_id":"relay-priv-1","session_id":%q,"caller_device_id":"alice-laptop","peer_device_id":"alice-win","role":"controller"}`, sessID),
				alice.AccessToken)
			if code != http.StatusOK {
				t.Fatalf("issue ticket: %d %s", code, raw)
			}
			var ticketResp struct {
				Ticket string `json:"ticket"`
			}
			if err := json.Unmarshal(raw, &ticketResp); err != nil {
				t.Fatalf("unmarshal ticket: %v", err)
			}
			claims, err := ticket.Verify(ticketPub, ticketResp.Ticket, "relay-priv-1", time.Now())
			if err != nil || claims.SessionIDHex != sessID || claims.Role != ticket.RoleController {
				t.Fatalf("ticket verify failed: claims=%+v err=%v", claims, err)
			}

			// Negative: cross-user ticket and self-connect rejected.
			code, _ = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/relays/tickets",
				fmt.Sprintf(`{"relay_id":"relay-priv-1","session_id":%q,"caller_device_id":"alice-laptop","peer_device_id":"bob-desktop","role":"controller"}`, sessID),
				alice.AccessToken)
			if code != http.StatusForbidden {
				t.Fatalf("cross-user ticket status=%d, want 403", code)
			}
			code, _ = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/relays/tickets",
				fmt.Sprintf(`{"relay_id":"relay-priv-1","session_id":%q,"caller_device_id":"alice-laptop","peer_device_id":"alice-laptop","role":"controller"}`, sessID),
				alice.AccessToken)
			if code != http.StatusBadRequest {
				t.Fatalf("self-connect ticket status=%d, want 400", code)
			}

			// Cross-user device revoke rejected (403).
			code, _ = httpJSON(t, client, http.MethodDelete, baseURL+"/api/v1/devices/alice-win", "", bob.AccessToken)
			if code != http.StatusForbidden {
				t.Fatalf("cross-user delete status=%d, want 403", code)
			}

			// Cross-user WS signaling rejected & self-connect WS signaling rejected.
			aliceCtrlWS := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-laptop", ctrlID)
			defer aliceCtrlWS.Close()
			aliceHostWS := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-win", hostID)
			defer aliceHostWS.Close()
			bobWS := dialPresenceWS(t, baseURL, bob.AccessToken, bob.User.ID, "bob-desktop", bobDevID)
			defer bobWS.Close()

			sendSig := func(c *ws.Conn, m presence.SignalMessage) {
				b, _ := json.Marshal(m)
				if err := c.WriteMessage(ws.OpcodeText, b); err != nil {
					t.Fatalf("write signal: %v", err)
				}
			}

			sendSig(aliceCtrlWS, presence.SignalMessage{Type: "signal.connect", SessionID: sessID, TargetDeviceID: "bob-desktop"})
			errMsg := readSignal(t, aliceCtrlWS, 2*time.Second)
			if errMsg.Type == "presence.update" {
				errMsg = readSignal(t, aliceCtrlWS, 2*time.Second)
			}
			for errMsg.Type == "presence.update" {
				errMsg = readSignal(t, aliceCtrlWS, 2*time.Second)
			}
			if errMsg.Type != "signal.error" || errMsg.Code != presence.ErrCodeForbidden {
				t.Fatalf("cross-user signal got %+v, want ERR_FORBIDDEN", errMsg)
			}

			sendSig(aliceCtrlWS, presence.SignalMessage{Type: "signal.connect", SessionID: sessID, TargetDeviceID: "alice-laptop"})
			errMsg = readSignal(t, aliceCtrlWS, 2*time.Second)
			for errMsg.Type == "presence.update" {
				errMsg = readSignal(t, aliceCtrlWS, 2*time.Second)
			}
			if errMsg.Type != "signal.error" || errMsg.Code != presence.ErrCodeSelfConnect {
				t.Fatalf("self-connect signal got %+v, want ERR_SELF_CONNECT", errMsg)
			}

			// Host busy enforcement: first connect succeeds, second concurrent session returns ERR_HOST_BUSY.
			sendSig(aliceCtrlWS, presence.SignalMessage{Type: "signal.connect", SessionID: sessID, TargetDeviceID: "alice-win"})
			gotHost := readSignal(t, aliceHostWS, 2*time.Second)
			for gotHost.Type == "presence.update" {
				gotHost = readSignal(t, aliceHostWS, 2*time.Second)
			}
			if gotHost.Type != "signal.connect" || gotHost.FromDeviceID != "alice-laptop" {
				t.Fatalf("host did not receive signal.connect: %+v", gotHost)
			}

			sessID2 := "2102030405060708090a0b0c0d0e0f22"
			sendSig(aliceCtrlWS, presence.SignalMessage{Type: "signal.connect", SessionID: sessID2, TargetDeviceID: "alice-win"})
			busyMsg := readSignal(t, aliceCtrlWS, 2*time.Second)
			for busyMsg.Type == "presence.update" {
				busyMsg = readSignal(t, aliceCtrlWS, 2*time.Second)
			}
			if busyMsg.Type != "signal.error" || busyMsg.Code != presence.ErrCodeHostBusy {
				t.Fatalf("expected ERR_HOST_BUSY, got %+v", busyMsg)
			}

			// Host-initiated signal.bye must broadcast busy=false for the host so controllers see it go idle immediately.
			sendSig(aliceHostWS, presence.SignalMessage{Type: "signal.bye", SessionID: sessID, TargetDeviceID: "alice-laptop"})
			sawIdleUpdate := false
			sawBye := false
			for !(sawIdleUpdate && sawBye) {
				msg := readSignal(t, aliceCtrlWS, 2*time.Second)
				if msg.Type == "presence.update" && msg.DeviceID == "alice-win" && !msg.Busy {
					sawIdleUpdate = true
				} else if msg.Type == "signal.bye" && msg.SessionID == sessID {
					sawBye = true
				}
			}
			sessID3 := "2102030405060708090a0b0c0d0e0f33"
			sendSig(aliceCtrlWS, presence.SignalMessage{Type: "signal.connect", SessionID: sessID3, TargetDeviceID: "alice-win"})
			gotHost2 := readSignal(t, aliceHostWS, 2*time.Second)
			for gotHost2.Type == "presence.update" {
				gotHost2 = readSignal(t, aliceHostWS, 2*time.Second)
			}
			if gotHost2.Type != "signal.connect" || gotHost2.SessionID != sessID3 {
				t.Fatalf("host did not receive subsequent signal.connect after bye: %+v", gotHost2)
			}
			_ = aliceCtrlWS.Close()
			gotBye := readSignal(t, aliceHostWS, 2*time.Second)
			for gotBye.Type == "presence.update" {
				gotBye = readSignal(t, aliceHostWS, 2*time.Second)
			}
			if gotBye.Type != "signal.bye" || gotBye.SessionID != sessID3 {
				t.Fatalf("host did not receive signal.bye on abrupt controller close: %+v", gotBye)
			}
			if srv.Presence().Status("alice-win").Busy {
				t.Fatal("alice-win must not remain busy after abrupt controller disconnect")
			}
			aliceCtrlWS = dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-laptop", ctrlID)
			defer aliceCtrlWS.Close()

			// Network flap CAS test: reconnect alice-win; old connection closes 200ms later -> must NOT mark offline!
			var offlineEvents int
			var mu sync.Mutex
			doneWatch := make(chan struct{})
			go func() {
				defer close(doneWatch)
				for {
					_ = aliceCtrlWS.SetReadDeadline(time.Now().Add(450 * time.Millisecond))
					_, data, err := aliceCtrlWS.ReadMessage()
					if err != nil {
						return
					}
					var m presence.SignalMessage
					if json.Unmarshal(data, &m) == nil && m.Type == "presence.update" && m.DeviceID == "alice-win" && !m.Online {
						mu.Lock()
						offlineEvents++
						mu.Unlock()
					}
				}
			}()

			aliceHostWS2 := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-win", hostID)
			defer aliceHostWS2.Close()
			time.Sleep(200 * time.Millisecond)
			_ = aliceHostWS.Close()
			<-doneWatch

			mu.Lock()
			gotOffline := offlineEvents
			mu.Unlock()
			if gotOffline != 0 {
				t.Fatalf("CAS flap test failed: observed %d false offline events", gotOffline)
			}
			if !srv.Presence().Status("alice-win").Online {
				t.Fatal("alice-win should remain online after replaced connection closed")
			}

			// Revocation test: disabling user immediately sends session.terminated and disconnects WS.
			if _, err := srv.Store().DisableUserAndRevoke(context.Background(), "alice", time.Now().UTC().UnixMilli()); err != nil {
				t.Fatalf("DisableUserAndRevoke: %v", err)
			}
			srv.revocations.Publish(context.Background(), auth.RevocationEvent{Type: auth.RevocationTypeUser, UserID: alice.User.ID})

			term := readSignal(t, aliceHostWS2, 2*time.Second)
			for term.Type == "presence.update" {
				term = readSignal(t, aliceHostWS2, 2*time.Second)
			}
			if term.Type != "session.terminated" {
				t.Fatalf("expected session.terminated on user disable, got %+v", term)
			}
		})
	}
}

func TestRevokedDeviceKeyRulesAndHubCanHostRefresh(t *testing.T) {
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			_, baseURL, _ := startControlTestServer(t, drv)
			client := &http.Client{Timeout: 5 * time.Second}
			alice := registerAndLogin(t, client, baseURL, "alice", "StrongPass!123")

			key1 := newTestIdentity(t)
			key2 := newTestIdentity(t)
			nowMs := time.Now().UTC().UnixMilli()

			register := func(id testIdentity, canHost bool, name string) (int, []byte) {
				return httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
					fmt.Sprintf(`{"device_id":"alice-box","name":%q,"platform":"linux","can_host":%t,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
						name, canHost, id.pubHex, nowMs, signDevicePop(id, alice.User.ID, "alice-box", "linux", canHost, nowMs)),
					alice.AccessToken)
			}

			if code, raw := register(key1, true, "Box 1"); code != http.StatusCreated {
				t.Fatalf("initial register = %d %s", code, raw)
			}

			// Connect host and controller WS, then downgrade alice-box can_host=false.
			hostWS := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-box", key1)
			defer hostWS.Close()
			ctrlID := newTestIdentity(t)
			if code, raw := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register",
				fmt.Sprintf(`{"device_id":"alice-ctrl","name":"Ctrl","platform":"macos","can_host":false,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
					ctrlID.pubHex, nowMs, signDevicePop(ctrlID, alice.User.ID, "alice-ctrl", "macos", false, nowMs)),
				alice.AccessToken); code != http.StatusCreated {
				t.Fatalf("register ctrl = %d %s", code, raw)
			}
			ctrlWS := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-ctrl", ctrlID)
			defer ctrlWS.Close()

			if code, raw := register(key1, false, "Box 1 NoHost"); code != http.StatusOK {
				t.Fatalf("update can_host=false = %d %s", code, raw)
			}
			sid := "3102030405060708090a0b0c0d0e0f44"
			b, _ := json.Marshal(presence.SignalMessage{Type: "signal.connect", SessionID: sid, TargetDeviceID: "alice-box"})
			if err := ctrlWS.WriteMessage(ws.OpcodeText, b); err != nil {
				t.Fatalf("write signal.connect: %v", err)
			}
			resp := readSignal(t, ctrlWS, 2*time.Second)
			for resp.Type == "presence.update" {
				resp = readSignal(t, ctrlWS, 2*time.Second)
			}
			if resp.Type != "signal.error" || resp.Code != presence.ErrCodeUnsupportedRole {
				t.Fatalf("expected ERR_UNSUPPORTED_ROLE after can_host downgraded to false, got %+v", resp)
			}

			// Soft-delete device.
			if code, raw := httpJSON(t, client, http.MethodDelete, baseURL+"/api/v1/devices/alice-box", "", alice.AccessToken); code != http.StatusNoContent {
				t.Fatalf("delete device = %d %s", code, raw)
			}

			// Re-registering with the same revoked key MUST fail (409).
			if code, raw := register(key1, true, "Revive Old Key"); code != http.StatusConflict {
				t.Fatalf("re-register with revoked key = %d %s, want 409", code, raw)
			}

			// Same owner re-registering with a fresh different key MUST succeed (201).
			if code, raw := register(key2, true, "Reinstalled Box"); code != http.StatusCreated {
				t.Fatalf("re-register with fresh key = %d %s, want 201", code, raw)
			}
			reWS := dialPresenceWS(t, baseURL, alice.AccessToken, alice.User.ID, "alice-box", key2)
			_ = reWS.Close()
		})
	}
}

