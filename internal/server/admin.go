package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
)

const adminRevocationPath = "/v1/admin/notify-revocation"

type adminRevocationRequest struct {
	UserID string `json:"user_id"`
}

func newAdminHandler(st *store.Store, hub *auth.RevocationHub) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+adminRevocationPath, func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		var req adminRevocationRequest
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		userID := strings.TrimSpace(req.UserID)
		if userID == "" {
			http.Error(w, "user_id required", http.StatusBadRequest)
			return
		}

		user, err := st.GetUserByID(r.Context(), userID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				http.Error(w, "user not found", http.StatusNotFound)
				return
			}
			http.Error(w, "database error", http.StatusInternalServerError)
			return
		}

		hub.Publish(r.Context(), auth.RevocationEvent{
			Type:        auth.RevocationTypeUser,
			UserID:      user.ID,
			AuthVersion: user.AuthVersion,
		})
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func encodeAdminRevocationBody(userID string) ([]byte, error) {
	return json.Marshal(adminRevocationRequest{UserID: userID})
}

func validateLoopbackAdminAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid admin endpoint addr %q: %w", addr, err)
	}
	if host != "127.0.0.1" {
		return "", fmt.Errorf("admin endpoint host %q must be 127.0.0.1", host)
	}
	if err := parsePort(port); err != nil {
		return "", fmt.Errorf("admin endpoint port %q: %w", port, err)
	}
	return net.JoinHostPort(host, port), nil
}

func notifyAdminRevocationBestEffort(ctx context.Context, cfg Config, userID string) error {
	runtimeDir, err := cfg.ResolveAdminRuntimeDir()
	if err != nil {
		return err
	}
	return notifyAdminRevocation(ctx, runtimeDir, userID)
}
