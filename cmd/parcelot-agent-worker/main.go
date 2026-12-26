// parcelot-agent-worker is the standalone isolated remediation agent runner.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dvorinka/parcelot/internal/agentworker"
	"github.com/dvorinka/parcelot/internal/egress"
)

func main() {
	if err := egress.InstallFromEnv(); err != nil {
		fmt.Fprintln(os.Stderr, "parcelot-agent-worker:", err)
		os.Exit(1)
	}
	logger := log.New(os.Stderr, "parcelot-agent-worker: ", log.LstdFlags|log.LUTC)
	cfg, err := agentworker.LoadConfig()
	if err != nil {
		logger.Fatalf("configuration error: %v", err)
	}
	runner, err := agentworker.NewRunner(cfg, logger)
	if err != nil {
		logger.Fatalf("initialization error: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runner.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("worker exited: %v", err)
	}
}
