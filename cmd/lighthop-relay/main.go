package main

import (
	"context"
	"os"

	"github.com/hewenyu/lighthop/internal/relay"
)

func main() {
	os.Exit(relay.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
