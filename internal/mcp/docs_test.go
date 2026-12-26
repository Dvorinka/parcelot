package mcp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedMCPDocsAreFresh(t *testing.T) {
	want := GenerateDocs()
	for _, rel := range []string{filepath.Join("..", "..", "docs", "mcp.md"), filepath.Join("..", "..", "docs", "integrations", "mcp.md")} {
		got, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s is stale; run: go run ./internal/agentsurface/gen", rel)
		}
	}
}
