// Package server implements the Lighthop control-plane server entry point.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const Version = "0.1.0"

type Config struct {
	ListenAddr  string `json:"listen_addr"`
	PublicURL   string `json:"public_url"`
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
}

func DefaultConfig() Config {
	return Config{ListenAddr: "127.0.0.1:8443"}
}

func parsePort(port string) error {
	if port == "" {
		return errors.New("port must be an integer in 1..65535")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("port %q must contain only ASCII digits", port)
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("port %q must be an integer in 1..65535", port)
	}
	return nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr is required")
	}
	_, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	if err := parsePort(port); err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	if c.PublicURL != "" {
		parsed, err := url.Parse(c.PublicURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return fmt.Errorf("public_url %q must be an absolute http or https URL with a host", c.PublicURL)
		}
		if parsed.User != nil {
			return fmt.Errorf("public_url %q must not embed credentials", c.PublicURL)
		}
		if strings.HasSuffix(parsed.Host, ":") {
			return fmt.Errorf("public_url %q has an empty port", c.PublicURL)
		}
		if explicitPort := parsed.Port(); explicitPort != "" {
			if err := parsePort(explicitPort); err != nil {
				return fmt.Errorf("public_url %q: %w", c.PublicURL, err)
			}
		}
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("tls_cert_file and tls_key_file must be set together")
	}
	return nil
}

func loadConfig(path string) (Config, error) {
	config := DefaultConfig()
	if path == "" {
		return config, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Config{}, fmt.Errorf("parse config %s: top-level JSON value must be an object", path)
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: trailing data after JSON object", path)
	}
	return config, nil
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "lighthop-server: %v\n", err)
		return 1
	}
	flags := flag.NewFlagSet("lighthop-server", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print version and exit")
	validateConfig := flags.Bool("validate-config", false, "validate configuration and exit")
	configPath := flags.String("config", "", "path to a JSON configuration file")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: lighthop-server [--version] [--validate-config] [--config <path>]")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "lighthop-server: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "lighthop-server %s\n", Version)
		return 0
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server: %v\n", err)
		return 1
	}
	if err := config.Validate(); err != nil {
		fmt.Fprintf(stderr, "lighthop-server: invalid configuration: %v\n", err)
		return 1
	}
	if *validateConfig {
		fmt.Fprintf(stdout, "configuration valid: listen_addr=%s\n", config.ListenAddr)
		return 0
	}
	flags.Usage()
	return 2
}
