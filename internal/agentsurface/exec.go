package agentsurface

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/dvorinka/parcelot/internal/settings"
)

// Request is the normalized HTTP request produced from catalog metadata.
type Request struct {
	Method      string
	Path        string
	Query       url.Values
	Headers     map[string]string
	Body        map[string]any
	BodyType    string
	BodyRaw     string // optional raw JSON override for arbitrary payloads
	BinaryFiles map[string]BinaryFile
}

// BinaryFile carries multipart binary upload bytes.
type BinaryFile struct {
	Filename string
	Data     []byte
}

// IsDestructive reports whether the operation changes or removes state in a
// way that requires explicit confirmation.
func (o Operation) IsDestructive() bool {
	if o.ConfirmRequired || o.Method == "DELETE" {
		return true
	}
	id := strings.ToLower(o.OperationID)
	for _, needle := range []string{"delete", "remove", "cancel", "revoke", "reset", "disable", "drain", "disconnect", "cleanup", "replay"} {
		if strings.Contains(id, needle) {
			return true
		}
	}
	return false
}

func normalizeArgName(name string) string {
	return strings.ReplaceAll(name, "-", "_")
}

func valueString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10), true
		}
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case json.Number:
		return t.String(), true
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

func typedValue(spec Param, v any) (any, error) {
	switch spec.Type {
	case "string":
		text, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("argument %q must be a string", spec.Name)
		}
		if len(spec.Enum) > 0 {
			found := false
			for _, allowed := range spec.Enum {
				if text == allowed {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("argument %q must be one of: %s", spec.Name, strings.Join(spec.Enum, ", "))
			}
		}
		return text, nil
	case "integer":
		switch n := v.(type) {
		case int:
			return int64(n), nil
		case int64:
			return n, nil
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return i, nil
			}
		case float64:
			if n == float64(int64(n)) {
				return int64(n), nil
			}
		case string:
			if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
				return i, nil
			}
		}
		return nil, fmt.Errorf("argument %q must be an integer", spec.Name)
	case "number":
		switch n := v.(type) {
		case float64:
			return n, nil
		case int:
			return float64(n), nil
		case int64:
			return float64(n), nil
		case json.Number:
			if f, err := n.Float64(); err == nil {
				return f, nil
			}
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil {
				return f, nil
			}
		}
		return nil, fmt.Errorf("argument %q must be a number", spec.Name)
	case "boolean":
		switch b := v.(type) {
		case bool:
			return b, nil
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(b))
			if err == nil {
				return parsed, nil
			}
		}
		return nil, fmt.Errorf("argument %q must be a boolean", spec.Name)
	case "array", "object":
		if text, ok := v.(string); ok {
			var decoded any
			if err := json.Unmarshal([]byte(text), &decoded); err != nil {
				return nil, fmt.Errorf("argument %q must be valid JSON: %v", spec.Name, err)
			}
			v = decoded
		}
		if spec.Type == "array" {
			items, ok := v.([]any)
			if !ok {
				return nil, fmt.Errorf("argument %q must be a JSON array", spec.Name)
			}
			return items, nil
		}
		object, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("argument %q must be a JSON object", spec.Name)
		}
		return object, nil
	default:
		return v, nil
	}
}

// BuildRequest validates arguments against one operation and produces the
// upstream HTTP request. Unknown arguments are rejected so CLI and MCP stay
// strict and predictable.
func BuildRequest(op Operation, args map[string]any) (Request, error) {
	normalized := make(map[string]any, len(args))
	for key, value := range args {
		normalized[normalizeArgName(key)] = value
	}
	allowed := map[string]bool{"body": true, "confirm": true, "action": true, "continuation": true}
	for _, p := range op.Params {
		allowed[p.Name] = true
	}
	for _, f := range op.BodyFields {
		allowed[f.Name] = true
	}
	for key := range normalized {
		if !allowed[key] {
			names := make([]string, 0, len(allowed))
			for name := range allowed {
				if name != "body" && name != "confirm" && name != "action" && name != "continuation" {
					names = append(names, name)
				}
			}
			sort.Strings(names)
			return Request{}, fmt.Errorf("unknown argument %q for %s; accepted: %s", key, op.OperationID, strings.Join(names, ", "))
		}
	}
	if _, ok := normalized["body"]; ok {
		if _, isMap := normalized["body"].(map[string]any); !isMap {
			if text, isString := normalized["body"].(string); isString {
				var decoded any
				if err := json.Unmarshal([]byte(text), &decoded); err != nil {
					return Request{}, fmt.Errorf("argument \"body\" must be a JSON object: %v", err)
				}
				object, isObject := decoded.(map[string]any)
				if !isObject {
					return Request{}, fmt.Errorf("argument \"body\" must be a JSON object")
				}
				normalized["body"] = object
			} else {
				return Request{}, fmt.Errorf("argument \"body\" must be a JSON object")
			}
		}
	}

	apiPath := op.Path
	if !strings.HasPrefix(apiPath, "/api/v1") {
		apiPath = "/api/v1" + apiPath
	}
	req := Request{Method: op.Method, Path: apiPath, Query: url.Values{}, Headers: map[string]string{}, BodyType: op.BodyType}
	seen := map[string]bool{}
	for _, p := range op.Params {
		raw, present := normalized[p.Name]
		if !present || raw == nil || (p.Type == "string" && strings.TrimSpace(fmt.Sprint(raw)) == "") {
			if p.Required && p.Name != "id" {
				return Request{}, fmt.Errorf("missing required argument %q", p.Name)
			}
			continue
		}
		value, err := typedValue(p, raw)
		if err != nil {
			return Request{}, err
		}
		text, _ := valueString(value)
		switch p.In {
		case "path":
			if strings.TrimSpace(text) == "" {
				return Request{}, fmt.Errorf("missing required argument %q", p.Name)
			}
			req.Path = strings.ReplaceAll(req.Path, "{"+p.Name+"}", url.PathEscape(text))
			seen[p.Name] = true
		case "query":
			req.Query.Set(p.Name, text)
			seen[p.Name] = true
		case "header":
			req.Headers[p.Name] = text
			seen[p.Name] = true
		}
	}
	// Any remaining {param} placeholders must be filled.
	for strings.Contains(req.Path, "{") {
		start := strings.Index(req.Path, "{")
		end := strings.Index(req.Path[start:], "}")
		if end < 0 {
			break
		}
		name := req.Path[start+1 : start+end]
		if name == "id" {
			// Generic {id} is always the first path parameter.
			for _, p := range op.Params {
				if p.In == "path" && p.Required && !seen[p.Name] {
					raw, present := normalized[p.Name]
					if !present {
						return Request{}, fmt.Errorf("missing required argument %q (path parameter %s)", p.Name, name)
					}
					text, _ := valueString(raw)
					req.Path = strings.ReplaceAll(req.Path, "{"+p.Name+"}", url.PathEscape(text))
					seen[p.Name] = true
				}
			}
			if strings.Contains(req.Path, "{"+name+"}") {
				return Request{}, fmt.Errorf("missing required path argument %q", name)
			}
			continue
		}
		return Request{}, fmt.Errorf("missing required path argument %q", name)
	}

	if len(op.BodyFields) > 0 || op.BodyType != "" {
		body := map[string]any{}
		if base, ok := normalized["body"].(map[string]any); ok {
			for k, v := range base {
				body[k] = v
			}
		}
		for _, f := range op.BodyFields {
			raw, present := normalized[f.Name]
			if !present || raw == nil {
				if f.Required {
					if _, bodyProvided := normalized["body"]; !bodyProvided {
						return Request{}, fmt.Errorf("missing required argument %q", f.Name)
					}
				}
				continue
			}
			if op.BodyType == "multipart/form-data" && f.Format == "binary" {
				data, ok := raw.([]byte)
				if !ok {
					text, isString := raw.(string)
					if !isString {
						return Request{}, fmt.Errorf("argument %q must be a file path or base64 string", f.Name)
					}
					decoded, err := decodeBase64OrText(text)
					if err != nil {
						return Request{}, fmt.Errorf("argument %q must be base64 file data", f.Name)
					}
					data = decoded
				}
				if req.BinaryFiles == nil {
					req.BinaryFiles = map[string]BinaryFile{}
				}
				req.BinaryFiles[f.Name] = BinaryFile{Filename: f.Name, Data: data}
				seen[f.Name] = true
				continue
			}
			value, err := typedValue(f, raw)
			if err != nil {
				return Request{}, err
			}
			body[f.Name] = value
			seen[f.Name] = true
		}
		// Required body fields supplied through raw `body` must be present too.
		if _, bodyProvided := normalized["body"]; bodyProvided {
			for _, f := range op.BodyFields {
				if f.In != "body" || !f.Required {
					continue
				}
				if _, ok := body[f.Name]; !ok {
					return Request{}, fmt.Errorf("missing required argument %q", f.Name)
				}
			}
		}
		req.Body = body
	}
	if req.Body == nil {
		if base, ok := normalized["body"].(map[string]any); ok {
			req.Body = base
			req.BodyType = "application/json"
		}
	}
	if len(req.Query) == 0 {
		req.Query = nil
	}
	return req, nil
}

func decodeBase64OrText(text string) ([]byte, error) {
	trimmed := strings.TrimSpace(text)
	trimmed = strings.TrimPrefix(trimmed, "base64:")
	return decodeStdBase64(trimmed)
}

// SplitActingKey removes action-style prefixes like "a/b" reserved for tool
// dispatch; catalog helpers only need plain operation lookup.
func LookupCLI(noun, verb string) (Operation, bool) {
	for _, op := range operations {
		if n, v := op.CLINounVerb(); n == noun && v == verb {
			return op, true
		}
	}
	return Operation{}, false
}

// CLINouns returns sorted noun -> verbs map for shell completion and help.
func CLINouns() map[string][]string {
	out := map[string][]string{}
	for _, op := range operations {
		n, v := op.CLINounVerb()
		if n == "" {
			continue
		}
		out[n] = append(out[n], v)
	}
	for noun := range out {
		sort.Strings(out[noun])
	}
	return out
}

// LookupMCP returns the operation backing a tool action.
func LookupMCP(tool, action string) (Operation, bool) {
	for _, op := range operations {
		if op.MCPTool() == tool && op.MCPAction() == action {
			return op, true
		}
	}
	return Operation{}, false
}

// MCPActions returns sorted action names for one tool.
func MCPActions(tool string) []string {
	var actions []string
	for _, op := range operations {
		if op.MCPTool() == tool {
			actions = append(actions, op.MCPAction())
		}
	}
	sort.Strings(actions)
	return actions
}

// OperationsForMCP returns operations covered by one task tool.
func OperationsForMCP(tool string) []Operation {
	var out []Operation
	for _, op := range operations {
		if op.MCPTool() == tool {
			out = append(out, op)
		}
	}
	return out
}

// RedactPreviewValue copies JSON values without exposing credentials in CLI or MCP previews.
func RedactPreviewValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			lower := strings.ToLower(key)
			entry, _ := settings.Lookup(lower)
			if entry.Secret || strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "api_key") || strings.Contains(lower, "private_key") || strings.Contains(lower, "pem") {
				out[key] = "[redacted]"
				continue
			}
			out[key] = RedactPreviewValue(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = RedactPreviewValue(item)
		}
		return out
	default:
		return value
	}
}
