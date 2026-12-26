package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
)

type autonomyResponse struct {
	Components []struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		Layer           string `json:"layer"`
		Control         string `json:"control"`
		Active          bool   `json:"active"`
		Target          string `json:"target"`
		Detail          string `json:"detail"`
		OfflineFallback string `json:"offline_fallback"`
	} `json:"components"`
	Summary struct {
		SelfHostedCount               int    `json:"self_hosted_count"`
		HybridCachedCount             int    `json:"hybrid_cached_count"`
		ExternalActiveCount           int    `json:"external_active_count"`
		ExternalOptionalInactiveCount int    `json:"external_optional_inactive_count"`
		AirgapReadyPct                int    `json:"airgap_ready_pct"`
		OfflineMode                   bool   `json:"offline_mode"`
		NextAction                    string `json:"next_action"`
	} `json:"summary"`
	OfflineMode bool `json:"offline_mode"`
}

func runAutonomyCLI(args []string) error {
	fs := flag.NewFlagSet("autonomy", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output raw JSON")
	profileFlag := fs.String("profile", "", "config profile name")
	urlFlag := fs.String("url", "", "control-plane base URL")
	tokenFlag := fs.String("token", "", "API token override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cl := resolveClient(*profileFlag, *urlFlag, *tokenFlag)
	var resp autonomyResponse
	_, body, err := cl.doJSON(context.Background(), http.MethodGet, "/api/v1/system/autonomy", nil, true, &resp)
	if err != nil {
		return err
	}
	if *asJSON {
		fmt.Println(string(body))
		return nil
	}
	fmt.Printf("Parcelot autonomy: %d%% of core capabilities operate offline today\n", resp.Summary.AirgapReadyPct)
	if resp.OfflineMode || resp.Summary.OfflineMode {
		fmt.Println("Offline mode: enabled (public outbound HTTP(S) is blocked)")
	}
	fmt.Printf("Self-hosted: %d | Hybrid cached: %d | External active: %d | Inactive opt-in: %d\n\n",
		resp.Summary.SelfHostedCount, resp.Summary.HybridCachedCount,
		resp.Summary.ExternalActiveCount, resp.Summary.ExternalOptionalInactiveCount)
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "COMPONENT\tLAYER\tCONTROL\tACTIVE\tTARGET")
	for _, item := range resp.Components {
		state := "no"
		if item.Active {
			state = "yes"
		}
		target := item.Target
		if target == "" {
			target = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", item.Name, item.Layer, item.Control, state, target)
	}
	_ = tw.Flush()
	if resp.Summary.NextAction != "" {
		fmt.Printf("\nNext step: %s\n", resp.Summary.NextAction)
	}
	return nil
}
