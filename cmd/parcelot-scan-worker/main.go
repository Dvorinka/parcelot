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
	"strings"
	"syscall"

	"github.com/dvorinka/parcelot/internal/buildinfo"
	"github.com/dvorinka/parcelot/internal/detonation"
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
	if len(os.Args) > 1 && os.Args[1] == "detonation-probe" {
		return detonation.RunCLI(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "malware-probe" {
		return scanworker.RunMalwareProbeCLI(os.Args[2:])
	}
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--version", "-version", "version":
			fmt.Print(versionInfoString())
			return nil
		case "--help", "-h", "help":
			fmt.Println("Usage: parcelot-scan-worker [--version]\n\nRun an isolated Parcelot scan worker configured by PARCELOT_SCAN_WORKER_* environment variables.")
			return nil
		default:
			return fmt.Errorf("unknown argument %q; supported: --version, --help", arg)
		}
	}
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
	logger.Printf("starting %s", buildinfo.Current().Display())
	return scanworker.NewRunner(cfg, logger).Serve(ctx)
}

func versionInfoString() string {
	info := buildinfo.Current()
	var b strings.Builder
	fmt.Fprintf(&b, "parcelot-scan-worker %s\n", info.Display())
	fmt.Fprintf(&b, "version=%s\n", info.Version)
	fmt.Fprintf(&b, "commit=%s\n", info.Commit)
	if info.BuildTime != "" {
		fmt.Fprintf(&b, "built_at=%s\n", info.BuildTime)
	}
	return b.String()
}
