// Command gen regenerates the API operation catalog and generated docs.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dvorinka/parcelot/internal/agentsurface"
	"github.com/dvorinka/parcelot/internal/mcp"
)

func main() {
	root := flag.String("root", ".", "repository root")
	check := flag.Bool("check", false, "verify generated files are current without writing")
	flag.Parse()
	files := map[string]func(string) ([]byte, error){
		filepath.Join("internal", "agentsurface", "catalog_gen.go"): agentsurface.GenerateCatalog,
		filepath.Join("docs", "api-coverage.md"):                    agentsurface.GenerateCoverageDoc,
		filepath.Join("docs", "cli.md"):                             agentsurface.GenerateCLIDoc,
		filepath.Join("llms.txt"):                                   agentsurface.GenerateLLMS,
		filepath.Join("internal", "agentsurface", "llms_gen.go"):    agentsurface.GenerateLLMSGo,
		filepath.Join("docs", "mcp.md"): func(string) ([]byte, error) {
			return mcp.GenerateDocs(), nil
		},
		filepath.Join("docs", "integrations", "mcp.md"): func(string) ([]byte, error) {
			return mcp.GenerateDocs(), nil
		},
	}
	names := []string{filepath.Join("internal", "agentsurface", "catalog_gen.go"), filepath.Join("docs", "api-coverage.md"), filepath.Join("docs", "cli.md"), filepath.Join("llms.txt"), filepath.Join("internal", "agentsurface", "llms_gen.go"), filepath.Join("docs", "mcp.md"), filepath.Join("docs", "integrations", "mcp.md")}
	failed := false
	for _, name := range names {
		want, err := files[name](*root)
		if err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
		path := filepath.Join(*root, name)
		if *check {
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(want) {
				fmt.Fprintf(os.Stderr, "generated file is stale: %s (run go run ./internal/agentsurface/gen)\n", name)
				failed = true
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", name)
	}
	if failed {
		os.Exit(1)
	}
}
