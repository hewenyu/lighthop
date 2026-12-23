// Package pgtest provides an isolated real PostgreSQL cluster and per-test schema helper.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const EnvPGDSN = "LIGHTHOP_TEST_PG_DSN"

type Cluster struct {
	baseDSN   string
	managed   bool
	tempDir   string
	dataDir   string
	pgCtlPath string
	port      int

	mu      sync.Mutex
	adminDB *sql.DB
	closed  bool
}

func Start() (*Cluster, error) {
	if envDSN := strings.TrimSpace(os.Getenv(EnvPGDSN)); envDSN != "" {
		c := &Cluster{baseDSN: envDSN}
		if err := c.openAdminDB(); err != nil {
			return nil, fmt.Errorf("connect %s: %w", EnvPGDSN, err)
		}
		return c, nil
	}

	initdbPath, pgCtlPath, err := findPostgresBinaries()
	if err != nil {
		return nil, err
	}

	tempDir, err := os.MkdirTemp("", "lhpg-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir for postgres: %w", err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(tempDir)
		}
	}()

	pwBytes := make([]byte, 16)
	if _, err := rand.Read(pwBytes); err != nil {
		return nil, fmt.Errorf("generate postgres password: %w", err)
	}
	password := hex.EncodeToString(pwBytes)
	pwFile := filepath.Join(tempDir, "pwfile")
	if err := os.WriteFile(pwFile, []byte(password+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write postgres pwfile: %w", err)
	}

	dataDir := filepath.Join(tempDir, "data")
	initCmd := exec.Command(
		initdbPath,
		"-D", dataDir,
		"-U", "postgres",
		"--pwfile="+pwFile,
		"--auth=scram-sha-256",
		"--no-sync",
		"--encoding=UTF8",
		"--locale=C",
	)
	if out, err := initCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("initdb failed: %w\n%s", err, string(out))
	}
	_ = os.Remove(pwFile)

	confPath := filepath.Join(dataDir, "postgresql.conf")
	baseConf, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("read postgresql.conf: %w", err)
	}

	logFile := filepath.Join(tempDir, "postgres.log")
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, err := reserveFreePort()
		if err != nil {
			return nil, fmt.Errorf("find free port for postgres: %w", err)
		}
		extraConf := fmt.Sprintf(
			"\nlisten_addresses = '127.0.0.1'\nport = %d\nunix_socket_directories = ''\nfsync = off\nsynchronous_commit = off\nfull_page_writes = off\nmax_connections = 50\n",
			port,
		)
		if err := os.WriteFile(confPath, append(append([]byte{}, baseConf...), []byte(extraConf)...), 0o600); err != nil {
			return nil, fmt.Errorf("write postgresql.conf: %w", err)
		}

		startEnv := withEnv(os.Environ(), "PGHOST=127.0.0.1", "PGPORT="+strconv.Itoa(port))
		if out, err := runPgCtl(pgCtlPath, tempDir, startEnv, "-D", dataDir, "-l", logFile, "-w", "start"); err != nil {
			_, _ = runPgCtl(pgCtlPath, tempDir, startEnv, "-D", dataDir, "-m", "immediate", "-w", "stop")
			logBytes, _ := os.ReadFile(logFile)
			lastErr = fmt.Errorf("pg_ctl start (port %d): %w\nstdout/stderr: %s\npostgres.log: %s", port, err, out, string(logBytes))
			continue
		}

		dsn := fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/postgres?sslmode=disable", password, port)
		cluster := &Cluster{
			baseDSN:   dsn,
			managed:   true,
			tempDir:   tempDir,
			dataDir:   dataDir,
			pgCtlPath: pgCtlPath,
			port:      port,
		}
		if err := cluster.openAdminDB(); err != nil {
			_, _ = runPgCtl(pgCtlPath, tempDir, startEnv, "-D", dataDir, "-m", "immediate", "-w", "stop")
			lastErr = fmt.Errorf("ping started postgres on port %d: %w", port, err)
			continue
		}
		cleanupOnErr = false
		return cluster, nil
	}
	return nil, lastErr
}

// runPgCtl captures output via a regular file instead of a pipe so background
// postgres.exe on Windows cannot keep an inherited pipe open after pg_ctl exits.
func runPgCtl(pgCtlPath, tempDir string, env []string, args ...string) (string, error) {
	outFile, err := os.CreateTemp(tempDir, "pgctl-*.out")
	if err != nil {
		return "", fmt.Errorf("create pg_ctl output file: %w", err)
	}
	outPath := outFile.Name()
	defer func() {
		_ = os.Remove(outPath)
	}()

	cmd := exec.Command(pgCtlPath, args...)
	cmd.Env = env
	cmd.Stdout = outFile
	cmd.Stderr = outFile
	runErr := cmd.Run()
	_ = outFile.Close()
	outBytes, _ := os.ReadFile(outPath)
	return string(outBytes), runErr
}

func (c *Cluster) openAdminDB() error {
	db, err := sql.Open("pgx", c.baseDSN)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return err
	}
	c.adminDB = db
	return nil
}

func (c *Cluster) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	db := c.adminDB
	c.adminDB = nil
	c.mu.Unlock()

	var errs []error
	if db != nil {
		if err := db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.managed {
		stopEnv := withEnv(os.Environ(), "PGHOST=127.0.0.1", "PGPORT="+strconv.Itoa(c.port))
		if out, err := runPgCtl(c.pgCtlPath, c.tempDir, stopEnv, "-D", c.dataDir, "-m", "immediate", "-w", "stop"); err != nil {
			errs = append(errs, fmt.Errorf("pg_ctl stop: %w (%s)", err, strings.TrimSpace(out)))
		}
		if err := os.RemoveAll(c.tempDir); err != nil {
			errs = append(errs, fmt.Errorf("remove postgres temp dir: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (c *Cluster) NewSchemaDSN(t testing.TB) string {
	t.Helper()
	if c == nil {
		t.Fatal("pgtest: cluster is nil")
	}
	randBytes := make([]byte, 8)
	if _, err := rand.Read(randBytes); err != nil {
		t.Fatalf("pgtest: random schema suffix: %v", err)
	}
	schema := "lh_test_" + hex.EncodeToString(randBytes)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("pgtest: create schema %s: %v", schema, err)
	}

	t.Cleanup(func() {
		c.mu.Lock()
		db := c.adminDB
		c.mu.Unlock()
		if db == nil {
			return
		}
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_, _ = db.ExecContext(dropCtx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
	})

	dsn, err := withSearchPath(c.baseDSN, schema)
	if err != nil {
		t.Fatalf("pgtest: build schema dsn: %v", err)
	}
	return dsn
}

func withSearchPath(baseDSN, schema string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(baseDSN))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			return "", err
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return baseDSN + " search_path=" + schema, nil
}

func reserveFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = ln.Close()
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected listener address type")
	}
	return addr.Port, nil
}

func withEnv(base []string, overrides ...string) []string {
	keys := make(map[string]string, len(overrides))
	for _, ov := range overrides {
		k, _, ok := strings.Cut(ov, "=")
		if ok {
			keys[strings.ToUpper(k)] = ov
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, item := range base {
		k, _, ok := strings.Cut(item, "=")
		if ok {
			if _, replaced := keys[strings.ToUpper(k)]; replaced {
				continue
			}
		}
		out = append(out, item)
	}
	out = append(out, overrides...)
	return out
}

func findPostgresBinaries() (string, string, error) {
	initdbName := "initdb"
	pgCtlName := "pg_ctl"
	if runtime.GOOS == "windows" {
		initdbName = "initdb.exe"
		pgCtlName = "pg_ctl.exe"
	}

	if initdbPath, err := exec.LookPath(initdbName); err == nil {
		if pgCtlPath, err := exec.LookPath(pgCtlName); err == nil {
			return initdbPath, pgCtlPath, nil
		}
	}

	var dirs []string
	switch runtime.GOOS {
	case "darwin":
		dirs = append(dirs, globReverse("/opt/homebrew/opt/postgresql@*/bin")...)
		dirs = append(dirs, globReverse("/usr/local/opt/postgresql@*/bin")...)
		dirs = append(dirs, "/opt/homebrew/bin", "/usr/local/bin")
	case "linux":
		dirs = append(dirs, globReverse("/usr/lib/postgresql/*/bin")...)
		dirs = append(dirs, "/usr/pgsql-*/bin")
	case "windows":
		if pgBin := strings.TrimSpace(os.Getenv("PGBIN")); pgBin != "" {
			dirs = append(dirs, pgBin)
		}
		if pgRoot := strings.TrimSpace(os.Getenv("PGROOT")); pgRoot != "" {
			dirs = append(dirs, filepath.Join(pgRoot, "bin"))
		}
		dirs = append(dirs, globReverse(`C:\Program Files\PostgreSQL\*\bin`)...)
	}

	for _, dir := range dirs {
		initdbPath := filepath.Join(dir, initdbName)
		pgCtlPath := filepath.Join(dir, pgCtlName)
		if fileExists(initdbPath) && fileExists(pgCtlPath) {
			return initdbPath, pgCtlPath, nil
		}
	}
	return "", "", fmt.Errorf("postgres binaries (%s, %s) not found in PATH or standard directories; install PostgreSQL or set %s", initdbName, pgCtlName, EnvPGDSN)
}

func globReverse(pattern string) []string {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	return matches
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
