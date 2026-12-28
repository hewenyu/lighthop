package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/presence"
	"github.com/hewenyu/lighthop/internal/server/store"
	"github.com/hewenyu/lighthop/internal/ticket"
	"github.com/hewenyu/lighthop/internal/ws"
)

const (
	devicePopMaxSkewMs = 5 * 60 * 1000
	ticketTTL          = 120 * time.Second
	maxControlBody     = 16 << 10
)

type controlAPI struct {
	store          *store.Store
	authSvc        *auth.Service
	presence       *presence.Hub
	ticketPriv     ed25519.PrivateKey
	ticketPubHex   string
	relays         []RelayDirectoryEntry
	relaysByID     map[string]RelayDirectoryEntry
	clock          func() time.Time
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeAPIJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	var body apiErrorBody
	body.Error.Code = code
	body.Error.Message = message
	writeAPIJSON(w, status, body)
}

func decodeControlJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "failed to read request body")
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "request body must be a JSON object")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "malformed JSON request body")
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "trailing data after JSON object")
		return false
	}
	return true
}

func isValidDeviceID(id string) bool {
	if len(id) < 3 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func parseEd25519Hex(pubHex string) (ed25519.PublicKey, string, bool) {
	lower := strings.ToLower(strings.TrimSpace(pubHex))
	if len(lower) != ed25519.PublicKeySize*2 {
		return nil, "", false
	}
	raw, err := hex.DecodeString(lower)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, "", false
	}
	return ed25519.PublicKey(raw), lower, true
}

func parseEd25519SigHex(sigHex string) ([]byte, bool) {
	lower := strings.ToLower(strings.TrimSpace(sigHex))
	if len(lower) != ed25519.SignatureSize*2 {
		return nil, false
	}
	raw, err := hex.DecodeString(lower)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, false
	}
	return raw, true
}

func DevicePopMessage(userID, deviceID, platform string, canHost bool, pubHexLower string, timestampMs int64) []byte {
	hostFlag := "0"
	if canHost {
		hostFlag = "1"
	}
	return []byte("lighthop-device-pop-v1\n" + userID + "\n" + deviceID + "\n" + platform + "\n" + hostFlag + "\n" + pubHexLower + "\n" + strconv.FormatInt(timestampMs, 10))
}

func WSPopMessage(userID, deviceID string, timestampMs int64) []byte {
	return []byte("lighthop-ws-pop-v1\n" + userID + "\n" + deviceID + "\n" + strconv.FormatInt(timestampMs, 10))
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func userHashHex(userID string) string {
	sum := sha256.Sum256([]byte("lighthop-user-hash-v1\x00" + userID))
	return hex.EncodeToString(sum[:16])
}

func (a *controlAPI) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/devices/register", a.handleRegisterDevice)
	mux.HandleFunc("GET /api/v1/devices", a.handleListDevices)
	mux.HandleFunc("DELETE /api/v1/devices/{id}", a.handleDeleteDevice)
	mux.HandleFunc("GET /api/v1/relays", a.handleListRelays)
	mux.HandleFunc("POST /api/v1/relays/tickets", a.handleIssueRelayTicket)
	mux.HandleFunc("GET /api/v1/ws", a.handleWS)
}

func (a *controlAPI) requireUser(w http.ResponseWriter, r *http.Request) (store.AuthSession, store.User, bool) {
	sess, user, err := a.authSvc.AuthenticateRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid_token", "missing or invalid bearer token")
		return store.AuthSession{}, store.User{}, false
	}
	return sess, user, true
}

type registerDeviceRequest struct {
	DeviceID          string `json:"device_id"`
	Name              string `json:"name"`
	Platform          string `json:"platform"`
	CanHost           bool   `json:"can_host"`
	IdentityPubKeyHex string `json:"identity_pubkey_hex"`
	TimestampMs       int64  `json:"timestamp_ms"`
	SignatureHex      string `json:"signature_hex"`
}

type deviceView struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Platform          string `json:"platform"`
	CanHost           bool   `json:"can_host"`
	IdentityPubKeyHex string `json:"identity_pubkey_hex"`
	Online            bool   `json:"online"`
	Busy              bool   `json:"busy"`
	LastSeenAtMs      int64  `json:"last_seen_at_ms"`
}

func (a *controlAPI) handleRegisterDevice(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	var req registerDeviceRequest
	if !decodeControlJSON(w, r, &req) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	name := strings.TrimSpace(req.Name)
	platform := strings.ToLower(strings.TrimSpace(req.Platform))
	if !isValidDeviceID(deviceID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_device_id", "device_id must be 3..64 ASCII [A-Za-z0-9._-]")
		return
	}
	if len(name) == 0 || len(name) > 80 {
		writeAPIError(w, http.StatusBadRequest, "invalid_device_name", "name must be 1..80 bytes")
		return
	}
	if !store.IsValidPlatform(platform) {
		writeAPIError(w, http.StatusBadRequest, "invalid_platform", "unsupported platform")
		return
	}
	if req.CanHost && !store.CanPlatformHost(platform) {
		writeAPIError(w, http.StatusBadRequest, "unsupported_role", "mobile platforms cannot register with can_host=true")
		return
	}
	pubKey, pubHex, ok := parseEd25519Hex(req.IdentityPubKeyHex)
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_pubkey", "identity_pubkey_hex must be 64 hex chars")
		return
	}
	sig, ok := parseEd25519SigHex(req.SignatureHex)
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "invalid_signature", "signature_hex must be 128 hex chars")
		return
	}
	nowMs := a.clock().UTC().UnixMilli()
	if req.TimestampMs <= 0 || absInt64(nowMs-req.TimestampMs) > devicePopMaxSkewMs {
		writeAPIError(w, http.StatusBadRequest, "invalid_timestamp", "timestamp_ms is outside the allowed clock skew")
		return
	}
	popMsg := DevicePopMessage(user.ID, deviceID, platform, req.CanHost, pubHex, req.TimestampMs)
	if !ed25519.Verify(pubKey, popMsg, sig) {
		writeAPIError(w, http.StatusBadRequest, "invalid_pop", "Ed25519 proof-of-possession signature verification failed")
		return
	}

	dev, created, err := a.store.RegisterDevice(r.Context(), store.DeviceRegistration{
		ID:                deviceID,
		UserID:            user.ID,
		Name:              name,
		Platform:          platform,
		CanHost:           req.CanHost,
		IdentityPubKeyHex: pubHex,
		NowMs:             nowMs,
	})
	if err != nil {
		if errors.Is(err, store.ErrDeviceRevoked) {
			writeAPIError(w, http.StatusConflict, "device_key_revoked", "revoked device identity key cannot be reused")
			return
		}
		if errors.Is(err, store.ErrDeviceKeyConflict) || errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusConflict, "device_key_conflict", "device_id is already registered with a different identity or owner")
			return
		}
		if errors.Is(err, store.ErrConstraint) {
			writeAPIError(w, http.StatusBadRequest, "invalid_device", "device violated platform constraints")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	a.presence.UpdateDeviceCapabilities(dev.ID, dev.CanHost)
	status := a.presence.Status(dev.ID)
	httpStatus := http.StatusOK
	if created {
		httpStatus = http.StatusCreated
	}
	writeAPIJSON(w, httpStatus, map[string]deviceView{
		"device": {
			ID:                dev.ID,
			Name:              dev.Name,
			Platform:          dev.Platform,
			CanHost:           dev.CanHost,
			IdentityPubKeyHex: dev.IdentityPubKeyHex,
			Online:            status.Online,
			Busy:              status.Busy,
			LastSeenAtMs:      dev.LastSeenAtMs,
		},
	})
}

func (a *controlAPI) handleListDevices(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	devices, err := a.store.ListUserDevices(r.Context(), user.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	ids := make([]string, len(devices))
	for i, d := range devices {
		ids[i] = d.ID
	}
	statuses := a.presence.StatusMap(ids)
	views := make([]deviceView, len(devices))
	for i, d := range devices {
		st := statuses[d.ID]
		views[i] = deviceView{
			ID:                d.ID,
			Name:              d.Name,
			Platform:          d.Platform,
			CanHost:           d.CanHost,
			IdentityPubKeyHex: d.IdentityPubKeyHex,
			Online:            st.Online,
			Busy:              st.Busy,
			LastSeenAtMs:      d.LastSeenAtMs,
		}
	}
	writeAPIJSON(w, http.StatusOK, map[string][]deviceView{"devices": views})
}

func (a *controlAPI) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if !isValidDeviceID(deviceID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_device_id", "invalid device id")
		return
	}
	nowMs := a.clock().UTC().UnixMilli()
	if _, err := a.store.RevokeDevice(r.Context(), user.ID, deviceID, nowMs); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "device_not_found", "device not found")
			return
		}
		if errors.Is(err, store.ErrForbidden) {
			writeAPIError(w, http.StatusForbidden, "forbidden", "device belongs to another account")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	a.presence.RevokeDevice(deviceID)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (a *controlAPI) handleListRelays(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.requireUser(w, r); !ok {
		return
	}
	enabled := make([]RelayDirectoryEntry, 0, len(a.relays))
	for _, entry := range a.relays {
		if entry.Enabled {
			enabled = append(enabled, entry)
		}
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ticket_verify_pubkey_hex": a.ticketPubHex,
		"relays":                   enabled,
	})
}

type issueTicketRequest struct {
	RelayID        string `json:"relay_id"`
	SessionIDHex   string `json:"session_id"`
	CallerDeviceID string `json:"caller_device_id"`
	PeerDeviceID   string `json:"peer_device_id"`
	Role           string `json:"role"`
}

func (a *controlAPI) handleIssueRelayTicket(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	var req issueTicketRequest
	if !decodeControlJSON(w, r, &req) {
		return
	}
	if req.CallerDeviceID == "" || req.PeerDeviceID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "caller_device_id and peer_device_id are required")
		return
	}
	if req.CallerDeviceID == req.PeerDeviceID {
		writeAPIError(w, http.StatusBadRequest, "self_connect", "caller_device_id and peer_device_id must differ")
		return
	}
	if req.Role != ticket.RoleController && req.Role != ticket.RoleHost {
		writeAPIError(w, http.StatusBadRequest, "invalid_role", "role must be controller or host")
		return
	}
	if _, err := ticket.ParseSessionIDHex(req.SessionIDHex); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_session_id", "session_id must be 32 lowercase non-zero hex chars")
		return
	}
	relayEntry, exists := a.relaysByID[req.RelayID]
	if !exists || !relayEntry.Enabled {
		writeAPIError(w, http.StatusNotFound, "relay_not_found", "relay is not available")
		return
	}

	callerDev, err := a.store.GetDevice(r.Context(), req.CallerDeviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "device_not_found", "caller device not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if callerDev.UserID != user.ID {
		writeAPIError(w, http.StatusForbidden, "forbidden", "caller device belongs to another account")
		return
	}
	if callerDev.Revoked() {
		writeAPIError(w, http.StatusForbidden, "device_revoked", "caller device is revoked")
		return
	}

	peerDev, err := a.store.GetDevice(r.Context(), req.PeerDeviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "device_not_found", "peer device not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if peerDev.UserID != user.ID {
		writeAPIError(w, http.StatusForbidden, "forbidden", "peer device belongs to another account")
		return
	}
	if peerDev.Revoked() {
		writeAPIError(w, http.StatusForbidden, "device_revoked", "peer device is revoked")
		return
	}
	if req.Role == ticket.RoleController && !peerDev.CanHost {
		writeAPIError(w, http.StatusBadRequest, "unsupported_role", "target peer device cannot host sessions")
		return
	}
	if req.Role == ticket.RoleHost && !callerDev.CanHost {
		writeAPIError(w, http.StatusBadRequest, "unsupported_role", "caller device cannot host sessions")
		return
	}

	expMs := a.clock().UTC().Add(ticketTTL).UnixMilli()
	tok, err := ticket.Sign(a.ticketPriv, ticket.Claims{
		V:            ticket.Version1,
		RelayID:      relayEntry.ID,
		SessionIDHex: req.SessionIDHex,
		Role:         req.Role,
		UserHash:     userHashHex(user.ID),
		ExpMs:        expMs,
		MaxBps:       relayEntry.MaxBps,
	})
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to sign relay ticket")
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ticket":                   tok,
		"relay_id":                 relayEntry.ID,
		"exp_ms":                   expMs,
		"max_bps":                  relayEntry.MaxBps,
		"ticket_verify_pubkey_hex": a.ticketPubHex,
	})
}

func (a *controlAPI) handleWS(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if !isValidDeviceID(deviceID) {
		writeAPIError(w, http.StatusBadRequest, "invalid_device_id", "device_id query parameter is required")
		return
	}
	dev, err := a.store.GetDevice(r.Context(), deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "device_not_found", "device not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if dev.UserID != user.ID {
		writeAPIError(w, http.StatusForbidden, "forbidden", "device belongs to another account")
		return
	}
	if dev.Revoked() {
		writeAPIError(w, http.StatusForbidden, "device_revoked", "device is revoked")
		return
	}

	tsRaw := strings.TrimSpace(r.Header.Get("X-Lighthop-Timestamp"))
	sigHex := strings.TrimSpace(r.Header.Get("X-Lighthop-Signature"))
	tsMs, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_timestamp", "X-Lighthop-Timestamp header is required")
		return
	}
	nowMs := a.clock().UTC().UnixMilli()
	if tsMs <= 0 || absInt64(nowMs-tsMs) > devicePopMaxSkewMs {
		writeAPIError(w, http.StatusBadRequest, "invalid_timestamp", "timestamp is outside the allowed clock skew")
		return
	}
	pubKey, _, ok := parseEd25519Hex(dev.IdentityPubKeyHex)
	if !ok {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "stored device key is invalid")
		return
	}
	sig, ok := parseEd25519SigHex(sigHex)
	if !ok || !ed25519.Verify(pubKey, WSPopMessage(user.ID, deviceID, tsMs), sig) {
		writeAPIError(w, http.StatusUnauthorized, "invalid_pop", "websocket device PoP signature failed")
		return
	}

	conn, err := ws.Upgrade(w, r, ws.UpgradeOptions{
		MaxMessageBytes: 64 << 10,
		CheckOrigin: func(req *http.Request) bool {
			return req.Header.Get("Origin") == ""
		},
	})
	if err != nil {
		return
	}
	a.presence.ServeConn(r.Context(), dev, sess, conn)
}
