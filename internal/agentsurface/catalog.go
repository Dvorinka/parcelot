// Package agentsurface holds the generated API operation catalog that drives
// the CLI command tree, MCP tool schemas and the CI-enforced coverage map.
package agentsurface

import "strings"

// Param describes one path, query or body field accepted by an API operation.
type Param struct {
	Name        string   `json:"name"`
	In          string   `json:"in"`
	Type        string   `json:"type"`
	Format      string   `json:"format,omitempty"`
	Required    bool     `json:"required,omitempty"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Default     string   `json:"default,omitempty"`
}

// Operation is the generated metadata for one OpenAPI operation plus its
// CLI/MCP coverage decision.
type Operation struct {
	OperationID     string  `json:"operation_id"`
	Method          string  `json:"method"`
	Path            string  `json:"path"`
	Summary         string  `json:"summary,omitempty"`
	Description     string  `json:"description,omitempty"`
	Params          []Param `json:"params,omitempty"`
	BodyFields      []Param `json:"body_fields,omitempty"`
	BodyType        string  `json:"body_type,omitempty"`
	CLI             string  `json:"cli"`
	MCP             string  `json:"mcp"`
	ConfirmRequired bool    `json:"confirm_required,omitempty"`
}

// Decoded MCP decision helpers.
func (o Operation) MCPTool() string {
	if !strings.HasPrefix(o.MCP, "parcelot_") {
		return ""
	}
	if i := strings.Index(o.MCP, ":"); i > 0 {
		return o.MCP[:i]
	}
	return o.MCP
}

func (o Operation) MCPAction() string {
	if i := strings.Index(o.MCP, ":"); i > 0 {
		return o.MCP[i+1:]
	}
	return ""
}

func (o Operation) CLINounVerb() (string, string) {
	parts := strings.Fields(o.CLI)
	if len(parts) < 2 || strings.HasPrefix(o.CLI, "excluded:") {
		return "", ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}

func (o Operation) ExcludedCLI() string {
	if strings.HasPrefix(o.CLI, "excluded:") {
		return strings.TrimPrefix(o.CLI, "excluded:")
	}
	return ""
}

func (o Operation) ExcludedMCP() string {
	if strings.HasPrefix(o.MCP, "excluded:") {
		return strings.TrimPrefix(o.MCP, "excluded:")
	}
	return ""
}

// All returns every operation in stable method/path order.
func All() []Operation { return operations }

// ByID returns the operation for an operationId.
func ByID(id string) (Operation, bool) {
	for _, op := range operations {
		if op.OperationID == id {
			return op, true
		}
	}
	return Operation{}, false
}
