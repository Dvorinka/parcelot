package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dvorinka/parcelot/internal/clusteragent"
)

func runClusterSyncCLI(args []string) error {
	fs := flag.NewFlagSet("cluster-sync", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	profileFlag := fs.String("profile", "", "Parcelot config profile name")
	urlFlag := fs.String("url", "", "control-plane base URL")
	tokenFlag := fs.String("token", "", "Parcelot API token override (needs write scope)")
	kubeAPI := fs.String("kube-api", "", "Kubernetes API URL (defaults to PARCELOT_KUBE_API_URL or in-cluster service)")
	kubeToken := fs.String("kube-token", "", "Kubernetes bearer token (defaults to in-cluster service account)")
	kubeCA := fs.String("kube-ca", "", "Kubernetes CA bundle path")
	insecure := fs.Bool("insecure-skip-tls-verify", false, "skip Kubernetes API TLS verification (lab only)")
	namespace := fs.String("namespace", "", "namespace to watch (empty watches all namespaces)")
	cluster := fs.String("cluster", "", "cluster name recorded with workloads")
	source := fs.String("source", "", "workload source label")
	interval := fs.Duration("interval", 0, "repeat every interval (0 runs once, suitable for a Kubernetes CronJob)")
	prune := fs.Bool("prune", true, "remove stale workloads missing from the snapshot")
	dryRun := fs.Bool("dry-run", false, "print the sync payload without posting")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := clusteragent.DefaultConfigFromEnvironment()
	cfg.APIURL = firstNonEmptyCLI(*kubeAPI, cfg.APIURL)
	cfg.Token = firstNonEmptyCLI(*kubeToken, cfg.Token)
	cfg.CAFile = firstNonEmptyCLI(*kubeCA, cfg.CAFile)
	cfg.Insecure = *insecure || cfg.Insecure
	cfg.Namespace = firstNonEmptyCLI(*namespace, cfg.Namespace)
	cfg.Cluster = firstNonEmptyCLI(*cluster, cfg.Cluster)
	cfg.Source = firstNonEmptyCLI(*source, cfg.Source)

	cl := resolveClient(*profileFlag, *urlFlag, *tokenFlag)
	if !*dryRun && strings.TrimSpace(cl.token) == "" {
		return fmt.Errorf("parcelot API token is required; run `parcelot connect` or set PARCELOT_TOKEN with write scope")
	}

	runOnce := func(ctx context.Context) error {
		workloads, err := clusteragent.Discover(ctx, cfg)
		if err != nil {
			return err
		}
		reqBody := clusteragent.BuildSyncRequest(cfg, workloads, *prune)
		if *dryRun {
			encoded, err := json.MarshalIndent(reqBody, "", "  ")
			if err != nil {
				return err
			}
			fmt.Println(string(encoded))
			return nil
		}
		res, err := clusteragent.Push(ctx, cl.base, cl.token, reqBody)
		if err != nil {
			return err
		}
		fmt.Printf("cluster-sync %s: %d workloads synced, %d pruned (%d discovered)\n",
			res.Cluster, res.SyncedCount, res.PrunedCount, len(workloads))
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *interval <= 0 {
		return runOnce(ctx)
	}
	if *interval < 15*time.Second {
		return fmt.Errorf("--interval must be at least 15s")
	}
	if err := runOnce(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "cluster-sync:", err)
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := runOnce(ctx); err != nil {
				fmt.Fprintln(os.Stderr, "cluster-sync:", err)
			}
		}
	}
}

func firstNonEmptyCLI(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func runFixWeekCLI(args []string) error {
	fs := flag.NewFlagSet("fix-week", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	limit := fs.Int("limit", 5, "maximum ranked fixes to return (1-10)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 1 || *limit > 10 {
		return fmt.Errorf("--limit must be between 1 and 10")
	}
	return printJSON("/api/v1/board/fix-this-week?limit="+strconv.Itoa(*limit), true)
}
