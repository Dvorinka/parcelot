// parcelot-scan-worker is the isolated scan worker executable. In this initial
// implementation it provides process-level development isolation only, not a
// production sandbox boundary.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/scanworker"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "parcelot-scan-worker:", err)
		os.Exit(1)
	}
}

func run() error {
	if err := egress.InstallFromEnv(); err != nil {
		return err
	}
	cfg, err := scanworker.LoadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stderr, "parcelot-scan-worker: ", log.LstdFlags|log.LUTC)
	return scanworker.NewRunner(cfg, logger).Serve(ctx)
}
