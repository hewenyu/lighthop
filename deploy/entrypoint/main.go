package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var Version = "0.1.0"

const (
	defaultServerBin = "/usr/local/bin/lighthop-server"
	defaultRelayBin  = "/usr/local/bin/lighthop-relay"
	usageLine        = "usage: lighthop <server|relay> [args...] | healthcheck <server|relay> [--config <path>] | --version"
)

type configProbe struct {
	ListenAddr  string `json:"listen_addr"`
	TLSCertFile string `json:"tls_cert_file"`
	Admin       struct {
		RuntimeDir string `json:"runtime_dir"`
	} `json:"admin"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, execProcess, os.Stdout, os.Stderr))
}

func run(
	args []string,
	getenv func(string) string,
	execFn func(string, []string, []string) error,
	stdout, stderr io.Writer,
) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usageLine)
		return 2
	}
	serverBin := defaultServerBin
	if v := strings.TrimSpace(getenv("LIGHTHOP_SERVER_BIN")); v != "" {
		serverBin = v
	}
	relayBin := defaultRelayBin
	if v := strings.TrimSpace(getenv("LIGHTHOP_RELAY_BIN")); v != "" {
		relayBin = v
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(stdout, usageLine)
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "lighthop %s (roles: server, relay)\n", Version)
		return 0
	case "server", "lighthop-server":
		normalizeServerRuntimeDirs(args[1:])
		if err := execFn(serverBin, append([]string{"lighthop-server"}, args[1:]...), os.Environ()); err != nil {
			fmt.Fprintf(stderr, "lighthop-entrypoint: exec %s: %v\n", serverBin, err)
			return 1
		}
		return 0
	case "relay", "lighthop-relay":
		if err := execFn(relayBin, append([]string{"lighthop-relay"}, args[1:]...), os.Environ()); err != nil {
			fmt.Fprintf(stderr, "lighthop-entrypoint: exec %s: %v\n", relayBin, err)
			return 1
		}
		return 0
	case "healthcheck":
		if err := runHealthcheck(args[1:]); err != nil {
			fmt.Fprintf(stderr, "lighthop-entrypoint: healthcheck: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "lighthop-entrypoint: unknown role %q\n%s\n", args[0], usageLine)
		return 2
	}
}

func extractConfigPath(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--config" || arg == "-config" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(arg, "--config=") {
			return strings.TrimPrefix(arg, "--config=")
		}
		if strings.HasPrefix(arg, "-config=") {
			return strings.TrimPrefix(arg, "-config=")
		}
	}
	return ""
}

func normalizeServerRuntimeDirs(args []string) {
	candidates := []string{"/run/lighthop"}
	if cfgPath := extractConfigPath(args); cfgPath != "" {
		if data, err := os.ReadFile(cfgPath); err == nil {
			var probe configProbe
			if json.Unmarshal(data, &probe) == nil {
				if dir := strings.TrimSpace(probe.Admin.RuntimeDir); dir != "" {
					candidates = append(candidates, filepath.Clean(dir))
				}
			}
		}
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, dir := range candidates {
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		ensurePrivateRuntimeDirMode(dir)
	}
}

func runHealthcheck(args []string) error {
	if len(args) == 0 {
		return errors.New("role required: server or relay")
	}
	role := args[0]
	var defaultPort string
	switch role {
	case "server", "lighthop-server":
		defaultPort = "8443"
	case "relay", "lighthop-relay":
		defaultPort = "9443"
	default:
		return fmt.Errorf("unknown role %q", role)
	}
	var cfgPath string
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--config" || arg == "-config":
			if i+1 >= len(rest) {
				return errors.New("--config requires a path")
			}
			cfgPath = rest[i+1]
			i++
		case strings.HasPrefix(arg, "--config="):
			cfgPath = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-config="):
			cfgPath = strings.TrimPrefix(arg, "-config=")
		default:
			return fmt.Errorf("unexpected argument %q", arg)
		}
	}
	scheme := "http"
	host := "127.0.0.1"
	port := defaultPort
	if cfgPath != "" {
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			return fmt.Errorf("read config %s: %w", cfgPath, err)
		}
		var probe configProbe
		if err := json.Unmarshal(data, &probe); err != nil {
			return fmt.Errorf("parse config %s: %w", cfgPath, err)
		}
		if addr := strings.TrimSpace(probe.ListenAddr); addr != "" {
			h, p, err := net.SplitHostPort(addr)
			if err != nil || p == "" {
				return fmt.Errorf("invalid listen_addr %q", addr)
			}
			switch strings.TrimSpace(h) {
			case "", "0.0.0.0":
				host = "127.0.0.1"
			case "::":
				host = "::1"
			default:
				host = strings.TrimSpace(h)
			}
			port = p
		}
		if strings.TrimSpace(probe.TLSCertFile) != "" {
			scheme = "https"
		}
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			},
		},
	}
	endpoint := fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(host, port))
	resp, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", endpoint, resp.StatusCode)
	}
	return nil
}
