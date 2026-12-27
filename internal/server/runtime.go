package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/presence"
	"github.com/hewenyu/lighthop/internal/server/store"
)

type Option func(*serverOptions)

type serverOptions struct {
	logger                *slog.Logger
	argon2Params          auth.Argon2Params
	hashConcurrency       int
	hashWaitTimeout       time.Duration
	accessTTL             time.Duration
	refreshTTL            time.Duration
	rateLimiterConfig     *auth.RateLimiterConfig
	clock                 func() time.Time
	sessionVerifyInterval time.Duration
	revocationObserver    []auth.RevocationObserver
}

func WithLogger(logger *slog.Logger) Option {
	return func(o *serverOptions) { o.logger = logger }
}

func WithArgon2Params(params auth.Argon2Params) Option {
	return func(o *serverOptions) { o.argon2Params = params }
}

func WithHashConcurrency(n int) Option {
	return func(o *serverOptions) { o.hashConcurrency = n }
}

func WithHashWaitTimeout(d time.Duration) Option {
	return func(o *serverOptions) { o.hashWaitTimeout = d }
}

func WithAccessTTL(d time.Duration) Option {
	return func(o *serverOptions) { o.accessTTL = d }
}

func WithRefreshTTL(d time.Duration) Option {
	return func(o *serverOptions) { o.refreshTTL = d }
}

func WithRateLimiterConfig(cfg auth.RateLimiterConfig) Option {
	return func(o *serverOptions) { o.rateLimiterConfig = &cfg }
}

func WithClock(clock func() time.Time) Option {
	return func(o *serverOptions) { o.clock = clock }
}

func WithSessionVerifyInterval(d time.Duration) Option {
	return func(o *serverOptions) { o.sessionVerifyInterval = d }
}

func WithRevocationObserver(obs auth.RevocationObserver) Option {
	return func(o *serverOptions) {
		if obs != nil {
			o.revocationObserver = append(o.revocationObserver, obs)
		}
	}
}

type Server struct {
	cfg          Config
	store        *store.Store
	auth         *auth.Service
	revocations  *auth.RevocationHub
	presence     *presence.Hub
	ticketPubHex string
	listener     net.Listener
	httpServer   *http.Server
	clock        func() time.Time
	logger       *slog.Logger

	stopCh    chan struct{}
	bgWg      sync.WaitGroup
	closeOnce sync.Once
}

func resolveTicketKey(seedHex string) (ed25519.PrivateKey, string, error) {
	var seed [ed25519.SeedSize]byte
	trimmed := strings.TrimSpace(seedHex)
	if trimmed == "" {
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, "", fmt.Errorf("generate ticket signing seed: %w", err)
		}
	} else {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != ed25519.SeedSize {
			return nil, "", errors.New("ticket_signing_seed_hex must be 64 hex chars")
		}
		copy(seed[:], raw)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, hex.EncodeToString(pub), nil
}

func NewServer(ctx context.Context, cfg Config, opts ...Option) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	var o serverOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	logger := o.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	ticketPriv, ticketPubHex, err := resolveTicketKey(cfg.TicketSigningSeedHex)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		return nil, err
	}

	hasher, err := auth.NewPasswordHasher(o.argon2Params, o.hashConcurrency, o.hashWaitTimeout)
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	var rlCfg auth.RateLimiterConfig
	if o.rateLimiterConfig != nil {
		rlCfg = *o.rateLimiterConfig
	}
	if len(rlCfg.TrustedProxies) == 0 {
		prefixes, err := cfg.TrustedProxyPrefixes()
		if err != nil {
			_ = st.Close()
			return nil, err
		}
		rlCfg.TrustedProxies = prefixes
	}

	hub := auth.NewRevocationHub()
	for _, obs := range o.revocationObserver {
		hub.Subscribe(obs)
	}

	presenceHub := presence.NewHub(presence.HubConfig{
		Store:                 st,
		Logger:                logger,
		Clock:                 o.clock,
		SessionVerifyInterval: o.sessionVerifyInterval,
	})
	hub.Subscribe(presenceHub)

	authSvc, err := auth.NewService(st, auth.ServiceConfig{
		AllowRegistration: cfg.Auth.AllowRegistration,
		AccessTTL:         o.accessTTL,
		RefreshTTL:        o.refreshTTL,
		Hasher:            hasher,
		RateLimiter:       auth.NewLoginRateLimiter(rlCfg),
		Revocations:       hub,
		Clock:             o.clock,
		Logger:            logger,
	})
	if err != nil {
		presenceHub.Close()
		_ = st.Close()
		return nil, err
	}

	relaysByID := make(map[string]RelayDirectoryEntry, len(cfg.Relays))
	for _, entry := range cfg.Relays {
		relaysByID[entry.ID] = entry
	}
	clockFn := o.clock
	if clockFn == nil {
		clockFn = func() time.Time { return time.Now().UTC() }
	}
	ctrlAPI := &controlAPI{
		store:        st,
		authSvc:      authSvc,
		presence:     presenceHub,
		ticketPriv:   ticketPriv,
		ticketPubHex: ticketPubHex,
		relays:       cfg.Relays,
		relaysByID:   relaysByID,
		clock:        clockFn,
	}

	mux := http.NewServeMux()
	authSvc.RegisterRoutes(mux)
	ctrlAPI.registerRoutes(mux)

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		presenceHub.Close()
		_ = st.Close()
		return nil, fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return &Server{
		cfg:          cfg,
		store:        st,
		auth:         authSvc,
		revocations:  hub,
		presence:     presenceHub,
		ticketPubHex: ticketPubHex,
		listener:     ln,
		httpServer:   httpSrv,
		clock:        clockFn,
		logger:       logger,
		stopCh:       make(chan struct{}),
	}, nil
}

func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

func (s *Server) Store() *store.Store {
	return s.store
}

func (s *Server) Presence() *presence.Hub {
	return s.presence
}

func (s *Server) TicketVerifyPublicKeyHex() string {
	return s.ticketPubHex
}

func (s *Server) SubscribeRevocations(obs auth.RevocationObserver) func() {
	return s.revocations.Subscribe(obs)
}

const (
	sessionPruneInterval  = 15 * time.Minute
	sessionPruneRetention = 24 * time.Hour
)

func (s *Server) pruneExpiredSessionsOnce(ctx context.Context) {
	cutoffMs := s.clock().UTC().Add(-sessionPruneRetention).UnixMilli()
	pCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := s.store.PruneExpiredSessions(pCtx, cutoffMs); err != nil && ctx.Err() == nil {
		s.logger.Warn("prune expired auth sessions failed", "err", err)
	}
}

func (s *Server) Serve(ctx context.Context) error {
	s.bgWg.Add(1)
	go func() {
		defer s.bgWg.Done()
		s.pruneExpiredSessionsOnce(ctx)
		ticker := time.NewTicker(sessionPruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.pruneExpiredSessionsOnce(ctx)
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		var err error
		if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
			err = s.httpServer.ServeTLS(s.listener, s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		} else {
			err = s.httpServer.Serve(s.listener)
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		closeErr := s.Close()
		serveErr := <-errCh
		if serveErr != nil {
			return serveErr
		}
		return closeErr
	case err := <-errCh:
		closeErr := s.Close()
		if err != nil {
			return err
		}
		return closeErr
	}
}

func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var errs []error
		if s.presence != nil {
			s.presence.Close()
		}
		if s.httpServer != nil {
			if err := s.httpServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		s.bgWg.Wait()
		if s.store != nil {
			if err := s.store.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		closeErr = errors.Join(errs...)
	})
	return closeErr
}
