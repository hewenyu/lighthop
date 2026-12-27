// Package server implements the Lighthop control-plane server entry point, HTTP authentication service, and user management CLI.
package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

var Version = "0.1.0"

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return RunWithStdin(ctx, args, os.Stdin, stdout, stderr)
}

func RunWithStdin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return runServe(ctx, args[1:], stdout, stderr)
		case "user":
			return runUser(ctx, args[1:], stdin, stdout, stderr)
		case "ticket-pubkey":
			return runTicketPubKey(ctx, args[1:], stdout, stderr)
		}
	}

	flags := flag.NewFlagSet("lighthop-server", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print version and exit")
	validateConfig := flags.Bool("validate-config", false, "validate configuration and exit")
	configPath := flags.String("config", "", "path to a JSON configuration file")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: lighthop-server [--version] [--validate-config] [--config <path>] | serve [--config <path>] | user <create|list|passwd|disable|enable> | ticket-pubkey --config <path>")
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
