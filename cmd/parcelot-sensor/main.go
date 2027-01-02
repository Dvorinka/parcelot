// parcelot-sensor is an optional, strictly passive network metadata analyzer
// and read-only Linux OS package inventory collector. It holds no PostgreSQL
// credentials and contains zero packet injection capability.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dvorinka/parcelot/internal/sensor"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: parcelot-sensor <analyze|host-inventory> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "analyze":
		fs := flag.NewFlagSet("analyze", flag.ExitOnError)
		obsFile := fs.String("observations", "", "JSON file containing passive Observation records")
		cfgFile := fs.String("config", "", "JSON file containing trusted Config baselines")
		_ = fs.Parse(os.Args[2:])
		if *obsFile == "" {
			fmt.Fprintln(os.Stderr, "--observations is required")
			os.Exit(2)
		}
		rawObs, err := os.ReadFile(*obsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var obs []sensor.Observation
		if err := json.Unmarshal(rawObs, &obs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var cfg sensor.Config
		if *cfgFile != "" {
			rawCfg, err := os.ReadFile(*cfgFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if err := json.Unmarshal(rawCfg, &cfg); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		alerts := sensor.AnalyzeObservations(obs, cfg)
		enc, _ := json.MarshalIndent(map[string]any{"passive_only": true, "alerts": alerts}, "", "  ")
		fmt.Println(string(enc))
	case "host-inventory":
		fs := flag.NewFlagSet("host-inventory", flag.ExitOnError)
		kind := fs.String("kind", "dpkg", "package database format: dpkg or apk")
		path := fs.String("path", "/var/lib/dpkg/status", "path to read-only status/installed file")
		_ = fs.Parse(os.Args[2:])
		raw, err := os.ReadFile(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var pkgs []sensor.HostPackage
		if *kind == "apk" {
			pkgs = sensor.ParseApkInstalled(raw)
		} else {
			pkgs = sensor.ParseDpkgStatus(raw)
		}
		enc, _ := json.MarshalIndent(map[string]any{"kind": *kind, "packages": pkgs}, "", "  ")
		fmt.Println(string(enc))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}
