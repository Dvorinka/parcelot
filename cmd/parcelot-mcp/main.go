// parcelot-mcp is the official read-only Parcelot Model Context Protocol server.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/mcp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "parcelot-mcp:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := egress.InstallFromEnv(); err != nil {
		return err
	}
	cfg, err := mcp.LoadConfig()
	if err != nil {
		return err
	}
	client := mcp.NewClient(cfg.Server, cfg.Token)
	return mcp.NewServerWithOptions(client, mcp.ServerOptions{EnableWrite: cfg.EnableWrite}).Serve(context.Background(), os.Stdin, os.Stdout)
}
