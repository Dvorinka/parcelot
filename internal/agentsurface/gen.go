package agentsurface

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

type oaSpec struct {
	Paths      map[string]map[string]oaOperation `yaml:"paths"`
	Components struct {
		Schemas map[string]oaSchema `yaml:"schemas"`
	} `yaml:"components"`
}

type oaOperation struct {
	OperationID string        `yaml:"operationId"`
	Summary     string        `yaml:"summary"`
	Description string        `yaml:"description"`
	Parameters  []oaParameter `yaml:"parameters"`
	RequestBody struct {
		Required bool `yaml:"required"`
		Content  map[string]struct {
			Schema oaSchema `yaml:"schema"`
		} `yaml:"content"`
	} `yaml:"requestBody"`
}

type oaParameter struct {
	Name        string   `yaml:"name"`
	In          string   `yaml:"in"`
	Description string   `yaml:"description"`
	Required    bool     `yaml:"required"`
	Schema      oaSchema `yaml:"schema"`
}

type oaSchema struct {
	Ref                  string              `yaml:"$ref"`
	Type                 string              `yaml:"type"`
	Format               string              `yaml:"format"`
	Description          string              `yaml:"description"`
	Enum                 []any               `yaml:"enum"`
	Default              any                 `yaml:"default"`
	Required             []string            `yaml:"required"`
	Properties           map[string]oaSchema `yaml:"properties"`
	Items                *oaSchema           `yaml:"items"`
	AdditionalProperties any                 `yaml:"additionalProperties"`
}

func resolveSchema(spec *oaSpec, s oaSchema, depth int) oaSchema {
	if depth > 6 || s.Ref == "" {
		return s
	}
	parts := strings.Split(s.Ref, "/")
	name := parts[len(parts)-1]
	resolved, ok := spec.Components.Schemas[name]
	if !ok {
		return s
	}
	resolved = resolveSchema(spec, resolved, depth+1)
	// Preserve local description/format if the reference overrides it.
	if s.Description != "" && resolved.Description == "" {
		resolved.Description = s.Description
	}
	return resolved
}

func stringList(values []any) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

func defaultString(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func paramFromSchema(name, in, description string, required bool, s oaSchema) Param {
	typ := s.Type
	if typ == "" && len(s.Properties) > 0 {
		typ = "object"
	}
	if typ == "" && s.Items != nil {
		typ = "array"
	}
	if s.Items != nil {
		if s.Format == "" {
			s.Format = s.Items.Format
		}
	}
	return Param{
		Name: name, In: in, Type: typ, Format: s.Format, Required: required,
		Description: strings.TrimSpace(description), Enum: stringList(s.Enum), Default: defaultString(s.Default),
	}
}

// Build loads openapi.yaml and decisions.json from root and assembles the catalog.
func Build(root string) ([]Operation, error) {
	raw, err := os.ReadFile(filepath.Join(root, "openapi.yaml"))
	if err != nil {
		return nil, err
	}
	var spec oaSpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("parse openapi.yaml: %w", err)
	}
	decisionsRaw, err := os.ReadFile(filepath.Join(root, "internal", "agentsurface", "decisions.json"))
	if err != nil {
		return nil, err
	}
	var decisions map[string]struct {
		CLI             string `json:"cli"`
		MCP             string `json:"mcp"`
		ConfirmRequired bool   `json:"confirm_required"`
	}
	if err := json.Unmarshal(decisionsRaw, &decisions); err != nil {
		return nil, fmt.Errorf("parse decisions.json: %w", err)
	}
	var ops []Operation
	var missing []string
	for path, methods := range spec.Paths {
		for rawMethod, op := range methods {
			method := strings.ToUpper(rawMethod)
			switch rawMethod {
			case "get", "post", "put", "patch", "delete":
			default:
				continue
			}
			if op.OperationID == "" {
				missing = append(missing, method+" "+path)
				continue
			}
			decision, ok := decisions[op.OperationID]
			if !ok {
				missing = append(missing, op.OperationID)
				continue
			}
			built := Operation{
				OperationID: op.OperationID, Method: method, Path: path,
				Summary: strings.TrimSpace(op.Summary), Description: strings.TrimSpace(op.Description),
				CLI: decision.CLI, MCP: decision.MCP, ConfirmRequired: decision.ConfirmRequired,
			}
			for _, p := range op.Parameters {
				resolved := resolveSchema(&spec, p.Schema, 0)
				built.Params = append(built.Params, paramFromSchema(p.Name, p.In, p.Description, p.Required, resolved))
			}
			sort.SliceStable(built.Params, func(i, j int) bool {
				if built.Params[i].In != built.Params[j].In {
					order := map[string]int{"path": 0, "query": 1, "header": 2}
					return order[built.Params[i].In] < order[built.Params[j].In]
				}
				return built.Params[i].Name < built.Params[j].Name
			})
			// Pick JSON body first, otherwise the single multipart/urlencoded body.
			bodyOrder := []string{"application/json", "multipart/form-data", "application/x-www-form-urlencoded"}
			var chosen string
			for _, ct := range bodyOrder {
				if _, ok := op.RequestBody.Content[ct]; ok {
					chosen = ct
					break
				}
			}
			if chosen == "" {
				for ct := range op.RequestBody.Content {
					chosen = ct
				}
			}
			if chosen != "" {
				content := op.RequestBody.Content[chosen]
				schema := resolveSchema(&spec, content.Schema, 0)
				built.BodyType = chosen
				requiredSet := map[string]bool{}
				for _, r := range schema.Required {
					requiredSet[r] = true
				}
				names := make([]string, 0, len(schema.Properties))
				for name := range schema.Properties {
					names = append(names, name)
				}
				sort.Strings(names)
				for _, name := range names {
					prop := resolveSchema(&spec, schema.Properties[name], 0)
					built.BodyFields = append(built.BodyFields, paramFromSchema(name, "body", prop.Description, requiredSet[name], prop))
				}
			}
			ops = append(ops, built)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("API operations missing a coverage decision: %s", strings.Join(missing, ", "))
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Path != ops[j].Path {
			return ops[i].Path < ops[j].Path
		}
		return methodRank(ops[i].Method) < methodRank(ops[j].Method)
	})
	return ops, nil
}

func methodRank(m string) int {
	return map[string]int{"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}[m]
}

// GenerateCatalog renders catalog_gen.go.
func GenerateCatalog(root string) ([]byte, error) {
	ops, err := Build(root)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("// Code generated by internal/agentsurface/gen; DO NOT EDIT.\n\npackage agentsurface\n\nvar operations = []Operation{\n")
	for _, op := range ops {
		fmt.Fprintf(&b, "\t{OperationID: %q, Method: %q, Path: %q, Summary: %q, Description: %q, CLI: %q, MCP: %q", op.OperationID, op.Method, op.Path, oneLine(op.Summary), oneLine(op.Description), op.CLI, op.MCP)
		if op.ConfirmRequired {
			b.WriteString(", ConfirmRequired: true")
		}
		if op.BodyType != "" {
			fmt.Fprintf(&b, ", BodyType: %q", op.BodyType)
		}
		if len(op.Params) > 0 {
			b.WriteString(", Params: []Param{")
			for _, p := range op.Params {
				fmt.Fprintf(&b, "\n\t\t{Name: %q, In: %q, Type: %q, Format: %q, Required: %t, Description: %q, Enum: %s, Default: %q},",
					p.Name, p.In, p.Type, p.Format, p.Required, oneLine(p.Description), quoteSlice(p.Enum), p.Default)
			}
			b.WriteString("\n\t}")
		}
		if len(op.BodyFields) > 0 {
			b.WriteString(", BodyFields: []Param{")
			for _, p := range op.BodyFields {
				fmt.Fprintf(&b, "\n\t\t{Name: %q, In: %q, Type: %q, Format: %q, Required: %t, Description: %q, Enum: %s, Default: %q},",
					p.Name, p.In, p.Type, p.Format, p.Required, oneLine(p.Description), quoteSlice(p.Enum), p.Default)
			}
			b.WriteString("\n\t}")
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n")
	return b.Bytes(), nil
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

func quoteSlice(items []string) string {
	if len(items) == 0 {
		return "nil"
	}
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = fmt.Sprintf("%q", item)
	}
	return "[]string{" + strings.Join(parts, ", ") + "}"
}

// CoverageStats returns counts of operations and how they are covered.
func CoverageStats(ops []Operation) (total, cliCovered, mcpCovered, both, excluded int) {
	excludedReasons := map[string]bool{}
	for _, op := range ops {
		total++
		cli := op.ExcludedCLI() == ""
		mcp := op.ExcludedMCP() == ""
		if cli {
			cliCovered++
		}
		if mcp {
			mcpCovered++
		}
		if cli && mcp {
			both++
		}
		if !cli && !mcp {
			excluded++
			excludedReasons[op.ExcludedCLI()] = true
		}
	}
	return
}

// GenerateCoverageDoc renders docs/api-coverage.md.
func GenerateCoverageDoc(root string) ([]byte, error) {
	ops, err := Build(root)
	if err != nil {
		return nil, err
	}
	total, cli, mcp, both, excluded := CoverageStats(ops)
	var b bytes.Buffer
	b.WriteString("# API coverage map\n\n")
	b.WriteString("Generated by `go run ./internal/agentsurface/gen` from `openapi.yaml` and `internal/agentsurface/decisions.json`. Do not edit by hand.\n\n")
	fmt.Fprintf(&b, "Operations: **%d**. CLI: **%d** (%0.1f%%), MCP: **%d** (%0.1f%%), both: **%d**. Excluded by design: **%d**.\n\n",
		total, cli, 100*float64(cli)/float64(total), mcp, 100*float64(mcp)/float64(total), both, excluded)
	b.WriteString("CI fails when a new OpenAPI operation has no decision in `internal/agentsurface/decisions.json`, when a decision references an unknown CLI command or MCP tool/action/resource, or when this file is stale.\n\n")
	b.WriteString("## Coverage decisions\n\n")
	b.WriteString("| Operation | Method | Path | CLI | MCP |\n| --- | --- | --- | --- | --- |\n")
	for _, op := range ops {
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %s | %s |\n", op.OperationID, op.Method, op.Path, coverageCell(op.CLI, "command"), coverageCell(op.MCP, "tool"))
	}
	b.WriteString("\n## Deliberate exclusions\n\n")
	groups := map[string][]Operation{}
	for _, op := range ops {
		if op.ExcludedCLI() != "" || op.ExcludedMCP() != "" {
			reason := op.ExcludedCLI()
			if reason == "" {
				reason = op.ExcludedMCP()
			}
			groups[reason] = append(groups[reason], op)
		}
	}
	reasons := make([]string, 0, len(groups))
	for r := range groups {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		fmt.Fprintf(&b, "### `%s`\n\n", r)
		for _, op := range groups[r] {
			fmt.Fprintf(&b, "- `%s` (%s `%s`): CLI %s, MCP %s\n", op.OperationID, op.Method, op.Path, coverageCell(op.CLI, "command"), coverageCell(op.MCP, "tool"))
		}
		b.WriteString("\n")
	}
	return b.Bytes(), nil
}

func coverageCell(value, kind string) string {
	if value == "" {
		return "missing"
	}
	if strings.HasPrefix(value, "excluded:") {
		return "excluded: `" + strings.TrimPrefix(value, "excluded:") + "`"
	}
	if strings.HasPrefix(value, "resource:") {
		return "resource `" + strings.TrimPrefix(value, "resource:") + "`"
	}
	if kind == "command" {
		return "`parcelot " + value + "`"
	}
	return "`" + value + "`"
}
