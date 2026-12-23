package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
)

type Option func(*serverOptions)

type serverOptions struct {
	logger             *slog.Logger
	argon2Params       auth.Argon2Params
	hashConcurrency    int
	hashWaitTimeout    time.Duration
	accessTTL          time.Duration
	refreshTTL         time.Duration
	rateLimiterConfig  *auth.RateLimiterConfig
	clock              func() time.Time
	revocationObserver []auth.RevocationObserver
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

func WithRevocationObserver(obs auth.RevocationObserver) Option {
	return func(o *serverOptions) {
		if obs != nil {
			o.revocationObserver = append(o.revocationObserver, obs)
		}
	}
}

type Server struct {
	cfg         Config
	store       *store.Store
	auth        *auth.Service
	revocations *auth.RevocationHub
	listener    net.Listener
	httpServer  *http.Server
	admin       *adminServer
	logger      *slog.Logger

	closeOnce sync.Once
}

func NewServer(ctx context.Context, cfg Config, opts ...Option) (*Server, error) {
	if err := cfg.validate(true); err != nil {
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
		_ = st.Close()
		return nil, err
	}

	runtimeDir, err := cfg.ResolveAdminRuntimeDir()
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	adminSrv, err := startAdminServer(runtimeDir, st, hub)
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = adminSrv.Close(shutdownCtx)
		cancel()
		_ = st.Close()
		return nil, fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           authSvc.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return &Server{
		cfg:         cfg,
		store:       st,
		auth:        authSvc,
		revocations: hub,
		listener:    ln,
		httpServer:  httpSrv,
		admin:       adminSrv,
		logger:      logger,
	}, nil
}

func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

func (s *Server) Store() *store.Store {
	return s.store
}

func (s *Server) SubscribeRevocations(obs auth.RevocationObserver) func() {
	return s.revocations.Subscribe(obs)
}

func (s *Server) Serve(ctx context.Context) error {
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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var errs []error
		if s.httpServer != nil {
			if err := s.httpServer.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		if s.admin != nil {
			if err := s.admin.Close(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if s.store != nil {
			if err := s.store.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		closeErr = errors.Join(errs...)
	})
	return closeErr
}
