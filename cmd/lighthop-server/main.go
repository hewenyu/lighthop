package main

import (
	"context"
	"os"

	"github.com/hewenyu/lighthop/internal/server"
)

func main() {
	os.Exit(server.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
