//go:build !windows

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
)

const adminSocketFilename = "admin.sock"

type adminServer struct {
	sockPath string
	listener net.Listener
	httpSrv  *http.Server
}

func maxUnixSocketPathLen() int {
	return len(syscall.RawSockaddrUnix{}.Path) - 1
}

func adminPathExceedsLimit(runtimeDir string) bool {
	return len(filepath.Join(runtimeDir, adminSocketFilename)) > maxUnixSocketPathLen()
}

func defaultShortAdminRuntimeDir(tag string) string {
	return filepath.Join("/tmp", fmt.Sprintf("lh-%d-%s", os.Geteuid(), tag))
}

func ensurePrivateUnixDir(dir string, create bool) error {
	dir = filepath.Clean(dir)
	createdByUs := false
	info, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			return err
		}
		parent := filepath.Dir(dir)
		if parent != "" && parent != "." && parent != dir {
			if err := os.MkdirAll(parent, 0o700); err != nil {
				return fmt.Errorf("create admin runtime parent dir %s: %w", parent, err)
			}
		}
		mkErr := os.Mkdir(dir, 0o700)
		if mkErr == nil {
			createdByUs = true
		} else if !errors.Is(mkErr, os.ErrExist) {
			return fmt.Errorf("create admin runtime dir %s: %w", dir, mkErr)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("admin runtime dir %s must not be a symlink", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("admin runtime dir %s is not a directory", dir)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("admin runtime dir %s: unable to verify owner", dir)
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("admin runtime dir %s owner uid %d != euid %d", dir, stat.Uid, os.Geteuid())
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		if !createdByUs {
			return fmt.Errorf("admin runtime dir %s has mode %04o, want 0700", dir, perm)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod admin runtime dir %s: %w", dir, err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
			return fmt.Errorf("admin runtime dir %s failed post-chmod verification", dir)
		}
	}
	return nil
}

func startAdminServer(runtimeDir string, st *store.Store, hub *auth.RevocationHub) (*adminServer, error) {
	sockPath := filepath.Join(runtimeDir, adminSocketFilename)
	if len(sockPath) > maxUnixSocketPathLen() {
		return nil, fmt.Errorf("admin socket path %q exceeds platform unix socket limit (%d bytes)", sockPath, maxUnixSocketPathLen())
	}
	if err := ensurePrivateUnixDir(runtimeDir, true); err != nil {
		return nil, err
	}

	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("admin socket path %s must not be a symlink", sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket path %s is not a unix socket", sockPath)
		}
		conn, dialErr := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("admin socket %s is already served by a running instance", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale admin socket %s: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat admin socket %s: %w", sockPath, err)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen admin unix socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod admin socket %s: %w", sockPath, err)
	}

	srv := &http.Server{
		Handler:           newAdminHandler(st, hub),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return &adminServer{
		sockPath: sockPath,
		listener: ln,
		httpSrv:  srv,
	}, nil
}

func (a *adminServer) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	err := a.httpSrv.Shutdown(ctx)
	_ = a.listener.Close()
	_ = os.Remove(a.sockPath)
	return err
}

func notifyAdminRevocation(ctx context.Context, runtimeDir, userID string) error {
	if err := ensurePrivateUnixDir(runtimeDir, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	sockPath := filepath.Join(runtimeDir, adminSocketFilename)
	if len(sockPath) > maxUnixSocketPathLen() {
		return fmt.Errorf("admin socket path %q exceeds platform unix socket limit", sockPath)
	}
	info, err := os.Lstat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("admin socket %s must not be a symlink", sockPath)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("admin socket %s is not a unix socket", sockPath)
	}

	body, err := encodeAdminRevocationBody(userID)
	if err != nil {
		return err
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+adminRevocationPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("admin notify-revocation returned status %d", resp.StatusCode)
	}
	return nil
}
