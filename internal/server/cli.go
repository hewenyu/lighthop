package server

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/store"
)

const maxStdinPasswordReadBytes = 4096

func sanitizeFlagError(err error) string {
	msg := err.Error()
	const undefinedPrefix = "flag provided but not defined: "
	if strings.HasPrefix(msg, undefinedPrefix) {
		flagName := msg[len(undefinedPrefix):]
		if idx := strings.IndexAny(flagName, "= \t\r\n"); idx >= 0 {
			flagName = flagName[:idx]
		}
		return "unknown flag " + flagName
	}
	const needsArgPrefix = "flag needs an argument: "
	if strings.HasPrefix(msg, needsArgPrefix) {
		flagName := msg[len(needsArgPrefix):]
		if idx := strings.IndexAny(flagName, "= \t\r\n"); idx >= 0 {
			flagName = flagName[:idx]
		}
		return "flag needs an argument " + flagName
	}
	return "invalid flag usage"
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server serve [--config <path>]")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server serve: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintln(stderr, "lighthop-server serve: unexpected arguments")
		usage()
		return 2
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server: %v\n", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "lighthop-server: invalid configuration: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(stderr, nil))
	srv, err := NewServer(ctx, cfg, WithLogger(logger))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "listening on %s (driver=%s)\n", srv.Addr(), cfg.Database.Driver)
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "lighthop-server: %v\n", err)
		return 1
	}
	return 0
}

func runUser(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user <create|list|passwd|disable|enable> [options]")
	}
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage()
		return 0
	case "create":
		return runUserCreate(ctx, args[1:], stdin, stdout, stderr)
	case "list":
		return runUserList(ctx, args[1:], stdout, stderr)
	case "passwd":
		return runUserPasswd(ctx, args[1:], stdin, stdout, stderr)
	case "disable":
		return runUserDisable(ctx, args[1:], stdout, stderr)
	case "enable":
		return runUserEnable(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, "lighthop-server user: unknown subcommand")
		usage()
		return 2
	}
}

func openMigratedStore(ctx context.Context, configPath string) (Config, *store.Store, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return Config{}, nil, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, nil, fmt.Errorf("invalid configuration: %w", err)
	}
	st, err := store.Open(ctx, cfg.Database)
	if err != nil {
		return Config{}, nil, err
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		return Config{}, nil, err
	}
	return cfg, st, nil
}

func readPassword(stdin io.Reader, stderr io.Writer, fromStdin bool) (string, int, error) {
	if fromStdin {
		if stdin == nil {
			return "", 2, errors.New("stdin is unavailable")
		}
		limited := io.LimitReader(stdin, maxStdinPasswordReadBytes+1)
		reader := bufio.NewReader(limited)
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", 1, fmt.Errorf("read password from stdin: %w", err)
		}
		if len(line) > maxStdinPasswordReadBytes {
			return "", 2, errors.New("password input exceeds maximum allowed line length")
		}
		extra, _ := io.ReadAll(io.LimitReader(reader, 16))
		if len(strings.TrimSpace(string(extra))) > 0 {
			return "", 2, errors.New("password stdin must contain only a single line")
		}
		line = strings.TrimSuffix(line, "\n")
		line = strings.TrimSuffix(line, "\r")
		if err := auth.ValidatePassword(line); err != nil {
			return "", 2, err
		}
		return line, 0, nil
	}

	file, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return "", 2, errors.New("stdin is not a terminal; pass --password-stdin")
	}
	fd := int(file.Fd())
	fmt.Fprint(stderr, "Password: ")
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		return "", 1, fmt.Errorf("read password: %w", err)
	}
	fmt.Fprint(stderr, "Confirm password: ")
	second, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		return "", 1, fmt.Errorf("confirm password: %w", err)
	}
	if string(first) != string(second) {
		return "", 2, errors.New("passwords do not match")
	}
	password := string(first)
	if err := auth.ValidatePassword(password); err != nil {
		return "", 2, err
	}
	return password, 0, nil
}

func runUserCreate(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server user create", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	passwordStdin := flags.Bool("password-stdin", false, "read password from stdin")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user create [--config <path>] [--password-stdin] <username>")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server user create: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "lighthop-server user create: expected exactly one <username> argument")
		usage()
		return 2
	}

	username, err := auth.NormalizeUsername(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return 2
	}
	password, code, err := readPassword(stdin, stderr, *passwordStdin)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return code
	}

	_, st, err := openMigratedStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 1, 5*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return 1
	}
	phc, err := hasher.Hash(ctx, password)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return 1
	}
	user, err := st.CreateUser(ctx, username, phc, time.Now().UTC().UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user create: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "created user %s (%s)\n", user.Username, user.ID)
	return 0
}

func runUserList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server user list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user list [--config <path>]")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server user list: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "lighthop-server user list: unexpected arguments")
		usage()
		return 2
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user list: %v\n", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "lighthop-server user list: invalid configuration: %v\n", err)
		return 1
	}
	if cfg.Database.Driver == store.DriverSQLite {
		if _, err := os.Stat(cfg.Database.Path); errors.Is(err, os.ErrNotExist) {
			return 0
		}
	}
	st, err := store.OpenReadOnly(ctx, cfg.Database)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user list: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	users, err := st.ListUsers(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user list: %v\n", err)
		return 1
	}
	for _, u := range users {
		status := "active"
		if u.Disabled() {
			status = "disabled"
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\tauth_version=%d\n", u.ID, u.Username, status, u.AuthVersion)
	}
	return 0
}

func runUserPasswd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server user passwd", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	passwordStdin := flags.Bool("password-stdin", false, "read password from stdin")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user passwd [--config <path>] [--password-stdin] <username>")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server user passwd: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "lighthop-server user passwd: expected exactly one <username> argument")
		usage()
		return 2
	}

	username, err := auth.NormalizeUsername(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return 2
	}
	password, code, err := readPassword(stdin, stderr, *passwordStdin)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return code
	}

	_, st, err := openMigratedStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 1, 5*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return 1
	}
	phc, err := hasher.Hash(ctx, password)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return 1
	}
	user, err := st.UpdateUserPasswordAndRevoke(ctx, username, phc, time.Now().UTC().UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user passwd: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "updated password for %s\n", user.Username)
	return 0
}

func runUserDisable(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server user disable", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user disable [--config <path>] <username>")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server user disable: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "lighthop-server user disable: expected exactly one <username> argument")
		usage()
		return 2
	}

	username, err := auth.NormalizeUsername(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user disable: %v\n", err)
		return 2
	}

	_, st, err := openMigratedStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user disable: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	user, err := st.DisableUserAndRevoke(ctx, username, time.Now().UTC().UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user disable: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "disabled user %s\n", user.Username)
	return 0
}

func runUserEnable(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server user enable", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server user enable [--config <path>] <username>")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server user enable: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() != 1 {
		fmt.Fprintln(stderr, "lighthop-server user enable: expected exactly one <username> argument")
		usage()
		return 2
	}

	username, err := auth.NormalizeUsername(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user enable: %v\n", err)
		return 2
	}

	_, st, err := openMigratedStore(ctx, *configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user enable: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	user, err := st.EnableUser(ctx, username, time.Now().UTC().UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server user enable: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "enabled user %s\n", user.Username)
	return 0
}

func runTicketPubKey(_ context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-server ticket-pubkey", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	usage := func() {
		fmt.Fprintln(stderr, "usage: lighthop-server ticket-pubkey --config <path>")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage()
			return 0
		}
		fmt.Fprintf(stderr, "lighthop-server ticket-pubkey: %s\n", sanitizeFlagError(err))
		usage()
		return 2
	}
	if flags.NArg() > 0 || strings.TrimSpace(*configPath) == "" {
		usage()
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server ticket-pubkey: %v\n", err)
		return 1
	}
	if strings.TrimSpace(cfg.TicketSigningSeedHex) == "" {
		fmt.Fprintln(stderr, "lighthop-server ticket-pubkey: ticket_signing_seed_hex is not configured")
		return 1
	}
	_, pubHex, err := resolveTicketKey(cfg.TicketSigningSeedHex)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-server ticket-pubkey: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, pubHex)
	return 0
}
