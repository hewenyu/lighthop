// Package auth implements local username/password authentication, Argon2id hashing, rate limiting, and session token lifecycle endpoints.
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hewenyu/lighthop/internal/server/store"
)

const (
	DefaultAccessTTL  = 15 * time.Minute
	DefaultRefreshTTL = 30 * 24 * time.Hour
	maxJSONBodyBytes  = 16 << 10
)

type ServiceConfig struct {
	AllowRegistration bool
	AccessTTL         time.Duration
	RefreshTTL        time.Duration
	Hasher            *PasswordHasher
	RateLimiter       *LoginRateLimiter
	Revocations       *RevocationHub
	Clock             func() time.Time
	Logger            *slog.Logger
}

type Service struct {
	store             *store.Store
	allowRegistration bool
	accessTTL         time.Duration
	refreshTTL        time.Duration
	hasher            *PasswordHasher
	rateLimiter       *LoginRateLimiter
	revocations       *RevocationHub
	clock             func() time.Time
	logger            *slog.Logger
}

func NewService(st *store.Store, cfg ServiceConfig) (*Service, error) {
	if st == nil {
		return nil, errors.New("auth: store is required")
	}
	hasher := cfg.Hasher
	if hasher == nil {
		var err error
		hasher, err = NewPasswordHasher(DefaultArgon2Params(), 0, 0)
		if err != nil {
			return nil, err
		}
	}
	accessTTL := cfg.AccessTTL
	if accessTTL <= 0 {
		accessTTL = DefaultAccessTTL
	}
	refreshTTL := cfg.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = DefaultRefreshTTL
	}
	rateLimiter := cfg.RateLimiter
	if rateLimiter == nil {
		rateLimiter = NewLoginRateLimiter(RateLimiterConfig{})
	}
	revocations := cfg.Revocations
	if revocations == nil {
		revocations = NewRevocationHub()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{
		store:             st,
		allowRegistration: cfg.AllowRegistration,
		accessTTL:         accessTTL,
		refreshTTL:        refreshTTL,
		hasher:            hasher,
		rateLimiter:       rateLimiter,
		revocations:       revocations,
		clock:             clock,
		logger:            logger,
	}, nil
}

func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/refresh", s.handleRefresh)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.handleMe)
}

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	return mux
}

func (s *Service) Revocations() *RevocationHub {
	return s.revocations
}

func (s *Service) Hasher() *PasswordHasher {
	return s.hasher
}

type userView struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

type credentialsRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenResponse struct {
	User               userView `json:"user"`
	TokenType          string   `json:"token_type"`
	AccessToken        string   `json:"access_token"`
	RefreshToken       string   `json:"refresh_token"`
	AccessExpiresAtMs  int64    `json:"access_expires_at_ms"`
	RefreshExpiresAtMs int64    `json:"refresh_expires_at_ms"`
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{
		Error: errorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds size limit"
		}
		return http.StatusBadRequest, "invalid_request", "failed to read request body"
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return http.StatusBadRequest, "invalid_request", "request body must be a JSON object"
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return http.StatusBadRequest, "invalid_request", "malformed JSON request body"
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "invalid_request", "trailing data after JSON object"
	}
	return 0, "", ""
}

func (s *Service) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func rejectBrowserOrigin(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		writeError(w, http.StatusForbidden, "forbidden_origin", "cross-origin browser requests are not allowed")
		return true
	}
	return false
}

func (s *Service) handleRegister(w http.ResponseWriter, r *http.Request) {
	if rejectBrowserOrigin(w, r) {
		return
	}
	if !s.allowRegistration {
		writeError(w, http.StatusForbidden, "registration_disabled", "self-registration is disabled")
		return
	}
	var req credentialsRequest
	if status, code, msg := decodeStrictJSON(w, r, &req); status != 0 {
		writeError(w, status, code, msg)
		return
	}
	username, err := NormalizeUsername(req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_username", "username must be 3..32 ASCII [A-Za-z0-9._-] starting and ending with a letter or digit")
		return
	}
	if err := ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_password", "password must be 8..128 bytes and contain no NUL byte")
		return
	}
	now := s.clock().UTC()
	clientKey := s.rateLimiter.ClientKey(r)
	if allowed, retryAfter := s.rateLimiter.ReserveRegister(clientKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many registration attempts")
		return
	}
	settled := false
	defer func() {
		if !settled {
			s.rateLimiter.ReleaseRegister(clientKey)
		}
	}()

	if _, err := s.store.GetUserByUsername(r.Context(), username); err == nil {
		settled = true
		s.rateLimiter.CommitRegister(clientKey, s.clock().UTC())
		writeError(w, http.StatusConflict, "username_taken", "username is already taken")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		s.logger.Error("register username check failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	phc, err := s.hasher.Hash(r.Context(), req.Password)
	if err != nil {
		if errors.Is(err, ErrHashOverloaded) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "service_busy", "authentication service is temporarily busy")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		s.logger.Error("register password hash failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	nowMs := s.clock().UTC().UnixMilli()
	user, err := s.store.CreateUser(r.Context(), username, phc, nowMs)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			settled = true
			s.rateLimiter.CommitRegister(clientKey, s.clock().UTC())
			writeError(w, http.StatusConflict, "username_taken", "username is already taken")
			return
		}
		s.logger.Error("register create user failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	settled = true
	s.rateLimiter.CommitRegister(clientKey, s.clock().UTC())
	s.logger.Info("user registered", "user_id", user.ID, "username", user.Username)
	writeJSON(w, http.StatusCreated, map[string]userView{
		"user": {ID: user.ID, Username: user.Username},
	})
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	if rejectBrowserOrigin(w, r) {
		return
	}
	var req credentialsRequest
	if status, code, msg := decodeStrictJSON(w, r, &req); status != 0 {
		writeError(w, status, code, msg)
		return
	}
	trimmedUser := strings.TrimSpace(req.Username)
	if trimmedUser == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}

	now := s.clock().UTC()
	rlUser := strings.ToLower(trimmedUser)
	clientKey := s.rateLimiter.ClientKey(r)
	if allowed, retryAfter := s.rateLimiter.Reserve(clientKey, rlUser, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts")
		return
	}
	settled := false
	defer func() {
		if !settled {
			s.rateLimiter.Release(clientKey, rlUser)
		}
	}()

	var (
		user      store.User
		userFound bool
	)
	normalized, normErr := NormalizeUsername(req.Username)
	if normErr == nil {
		found, err := s.store.GetUserByUsername(r.Context(), normalized)
		if err == nil {
			user = found
			userFound = true
		} else if !errors.Is(err, store.ErrNotFound) {
			s.logger.Error("login user lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}

	if !userFound || user.Disabled() || ValidatePassword(req.Password) != nil {
		if err := s.hasher.VerifyDummy(r.Context(), req.Password); err != nil {
			if errors.Is(err, ErrHashOverloaded) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, "service_busy", "authentication service is temporarily busy")
				return
			}
			if r.Context().Err() != nil {
				return
			}
		}
		settled = true
		s.rateLimiter.CommitFailure(clientKey, rlUser, s.clock().UTC())
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	matched, err := s.hasher.Verify(r.Context(), req.Password, user.PasswordPHC)
	if err != nil {
		if errors.Is(err, ErrHashOverloaded) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "service_busy", "authentication service is temporarily busy")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		settled = true
		s.rateLimiter.CommitFailure(clientKey, rlUser, s.clock().UTC())
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if !matched {
		settled = true
		s.rateLimiter.CommitFailure(clientKey, rlUser, s.clock().UTC())
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	accessToken, accessHash, err := GenerateOpaqueToken()
	if err != nil {
		s.logger.Error("login generate access token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	refreshToken, refreshHash, err := GenerateOpaqueToken()
	if err != nil {
		s.logger.Error("login generate refresh token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	nowMs := s.clock().UTC().UnixMilli()
	accessExpMs := nowMs + s.accessTTL.Milliseconds()
	refreshExpMs := nowMs + s.refreshTTL.Milliseconds()
	sess, err := s.store.CreateSessionForActiveUser(
		r.Context(),
		user.ID,
		user.AuthVersion,
		accessHash,
		refreshHash,
		nowMs,
		accessExpMs,
		refreshExpMs,
	)
	if err != nil {
		if errors.Is(err, store.ErrUserInactive) {
			settled = true
			s.rateLimiter.CommitFailure(clientKey, rlUser, s.clock().UTC())
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		}
		s.logger.Error("login create session failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	settled = true
	s.rateLimiter.ReleaseSuccess(clientKey, rlUser)
	s.logger.Info("user logged in", "user_id", user.ID, "family_id", sess.FamilyID)
	writeJSON(w, http.StatusOK, tokenResponse{
		User:               userView{ID: user.ID, Username: user.Username},
		TokenType:          "Bearer",
		AccessToken:        accessToken,
		RefreshToken:       refreshToken,
		AccessExpiresAtMs:  sess.AccessExpiresAtMs,
		RefreshExpiresAtMs: sess.RefreshExpiresAtMs,
	})
}

func (s *Service) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if rejectBrowserOrigin(w, r) {
		return
	}
	var req refreshRequest
	if status, code, msg := decodeStrictJSON(w, r, &req); status != 0 {
		writeError(w, status, code, msg)
		return
	}
	if req.RefreshToken == "" || strings.ContainsAny(req.RefreshToken, " \t\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	now := s.clock().UTC()
	clientKey := s.rateLimiter.ClientKey(r)
	if allowed, retryAfter := s.rateLimiter.AllowRefreshIP(clientKey, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many refresh attempts")
		return
	}
	refreshHash := HashToken(req.RefreshToken)
	if allowed, retryAfter := s.rateLimiter.CheckRefreshTokenFailure(refreshHash, now); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many refresh attempts")
		return
	}
	familyID, famErr := s.store.GetRefreshTokenFamily(r.Context(), refreshHash)
	knownToken := famErr == nil
	if knownToken {
		if allowed, retryAfter := s.rateLimiter.CheckRefreshFamily(familyID, now); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many token rotations")
			return
		}
	} else if !errors.Is(famErr, store.ErrNotFound) {
		s.logger.Error("refresh lookup family failed", "err", famErr)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	newAccess, newAccessHash, err := GenerateOpaqueToken()
	if err != nil {
		s.logger.Error("refresh generate access token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	newRefresh, newRefreshHash, err := GenerateOpaqueToken()
	if err != nil {
		s.logger.Error("refresh generate refresh token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	nowMs := s.clock().UTC().UnixMilli()
	res, err := s.store.RotateRefreshToken(
		r.Context(),
		refreshHash,
		newAccessHash,
		newRefreshHash,
		nowMs,
		nowMs+s.accessTTL.Milliseconds(),
	)
	if err != nil {
		if errors.Is(err, store.ErrTokenReplayed) {
			s.logger.Warn("refresh token replay detected; family revoked", "user_id", res.UserID, "family_id", res.FamilyID)
			s.revocations.Publish(r.Context(), RevocationEvent{
				Type:        RevocationTypeFamily,
				UserID:      res.UserID,
				FamilyID:    res.FamilyID,
				AuthVersion: res.AuthVersion,
			})
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			if !knownToken {
				s.rateLimiter.RecordRefreshFailure(clientKey, refreshHash, s.clock().UTC())
			}
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
			return
		}
		s.logger.Error("refresh rotate token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.rateLimiter.RecordRefreshFamily(res.FamilyID, s.clock().UTC())

	writeJSON(w, http.StatusOK, tokenResponse{
		User:               userView{ID: res.User.ID, Username: res.User.Username},
		TokenType:          "Bearer",
		AccessToken:        newAccess,
		RefreshToken:       newRefresh,
		AccessExpiresAtMs:  res.Session.AccessExpiresAtMs,
		RefreshExpiresAtMs: res.Session.RefreshExpiresAtMs,
	})
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_token", "missing or invalid bearer token")
		return
	}
	nowMs := s.clock().UTC().UnixMilli()
	familyID, userID, authVersion, err := s.store.RevokeSessionFamilyByAccessHash(r.Context(), HashToken(token), nowMs)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
			return
		}
		s.logger.Error("logout revoke session failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.revocations.Publish(r.Context(), RevocationEvent{
		Type:        RevocationTypeFamily,
		UserID:      userID,
		FamilyID:    familyID,
		AuthVersion: authVersion,
	})
	setSecurityHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	token, ok := extractBearerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_token", "missing or invalid bearer token")
		return
	}
	nowMs := s.clock().UTC().UnixMilli()
	_, user, err := s.store.LookupActiveAccessSession(r.Context(), HashToken(token), nowMs)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired token")
			return
		}
		s.logger.Error("me lookup session failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]userView{
		"user": {ID: user.ID, Username: user.Username},
	})
}

func (s *Service) AuthenticateRequest(r *http.Request) (store.AuthSession, store.User, error) {
	token, ok := extractBearerToken(r)
	if !ok {
		return store.AuthSession{}, store.User{}, store.ErrNotFound
	}
	nowMs := s.clock().UTC().UnixMilli()
	return s.store.LookupActiveAccessSession(r.Context(), HashToken(token), nowMs)
}

func extractBearerToken(r *http.Request) (string, bool) {
	if q := r.URL.Query(); q.Has("token") || q.Has("access_token") {
		return "", false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	const prefix = "Bearer "
	raw := values[0]
	if !strings.HasPrefix(raw, prefix) {
		return "", false
	}
	token := raw[len(prefix):]
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}
