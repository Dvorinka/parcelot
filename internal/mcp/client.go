package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/dvorinka/parcelot/internal/egress"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxAPIResponseBytes = 8 << 20
	// MaxResourceBytes caps MCP resource reads so an oversized SBOM, SARIF,
	// diff, VEX or report cannot be buffered without bound.
	MaxResourceBytes = 24 << 10
)

// Backend is the upstream API contract used by MCP tools. Client uses HTTP;
// the embedded API server uses an in-process adapter so streamable HTTP calls
// traverse the same authentication, authorization and audit path.
type Backend interface {
	Get(ctx context.Context, path string, query url.Values) (map[string]any, error)
	Post(ctx context.Context, path string, payload map[string]any) (map[string]any, error)
	Do(ctx context.Context, method, path string, query url.Values, body map[string]any, rawBody []byte, contentType string, headers map[string]string) (map[string]any, error)
	GetRaw(ctx context.Context, method, path string, query url.Values, headers map[string]string) (RawResponse, error)
	BaseURL() string
}

// RawResponse is a bounded non-JSON upstream response (for example SBOM documents).
type RawResponse struct {
	Status      int
	ContentType string
	Body        []byte
}

// Client is an authenticated operator API client. By default Parcelot MCP exposes
// read-only GET tools; write calls are opt-in and server-enforced via scopes.
type Client struct {
	base  string
	token string
	http  *http.Client
}

func (c *Client) BaseURL() string { return c.base }

func NewClient(server, token string) *Client {
	return &Client{base: strings.TrimRight(server, "/"), token: token, http: egress.WrapClient(&http.Client{Timeout: 20 * time.Second})}
}

func (c *Client) Get(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodGet, path, query, nil, http.StatusOK)
}

func (c *Client) Post(ctx context.Context, path string, payload map[string]any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, path, nil, payload, http.StatusOK, http.StatusCreated, http.StatusAccepted)
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, payload map[string]any, expected ...int) (map[string]any, error) {
	endpoint := c.base + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "parcelot-mcp/"+serverVersion)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the Parcelot API request failed: %s", c.redact(err.Error()))
	}
	defer func() { _ = res.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read Parcelot API response: %s", c.redact(readErr.Error()))
	}
	if len(data) > maxAPIResponseBytes {
		return nil, fmt.Errorf("the Parcelot API response exceeds the %d byte limit", maxAPIResponseBytes)
	}
	statusOK := false
	for _, want := range expected {
		if res.StatusCode == want {
			statusOK = true
			break
		}
	}
	if !statusOK {
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", res.StatusCode, c.redact(errorDetailWithToken(data, c.token)))
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the Parcelot API returned malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("the Parcelot API returned trailing data after the JSON document")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the Parcelot API returned JSON %T instead of an object", value)
	}
	redactJSONStrings(object, c.token)
	return object, nil
}

// Do performs an arbitrary catalog-driven operation against the upstream API
// and accepts any 2xx JSON object response.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body map[string]any, rawBody []byte, contentType string, headers map[string]string) (map[string]any, error) {
	endpoint := c.base + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	var reader io.Reader
	if rawBody != nil {
		reader = bytes.NewReader(rawBody)
	} else if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
		if contentType == "" {
			contentType = "application/json"
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "parcelot-mcp/"+serverVersion)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the Parcelot API request failed: %s", c.redact(err.Error()))
	}
	defer func() { _ = res.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("read Parcelot API response: %s", c.redact(readErr.Error()))
	}
	if len(data) > maxAPIResponseBytes {
		return nil, fmt.Errorf("the Parcelot API response exceeds the %d byte limit", maxAPIResponseBytes)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("the Parcelot API returned status %d: %s", res.StatusCode, c.redact(errorDetailWithToken(data, c.token)))
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the Parcelot API returned malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("the Parcelot API returned trailing data after the JSON document")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the Parcelot API returned JSON %T instead of an object", value)
	}
	redactJSONStrings(object, c.token)
	return object, nil
}

// GetRaw fetches a non-JSON or large document for MCP resource reads.
func (c *Client) GetRaw(ctx context.Context, method, path string, query url.Values, headers map[string]string) (RawResponse, error) {
	endpoint := c.base + path
	if encoded := query.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return RawResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "parcelot-mcp/"+serverVersion)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return RawResponse{}, fmt.Errorf("the Parcelot API request failed: %s", c.redact(err.Error()))
	}
	defer func() { _ = res.Body.Close() }()
	data, readErr := io.ReadAll(io.LimitReader(res.Body, MaxResourceBytes+1))
	if readErr != nil {
		return RawResponse{}, fmt.Errorf("read Parcelot API response: %s", c.redact(readErr.Error()))
	}
	if len(data) > MaxResourceBytes {
		return RawResponse{}, fmt.Errorf("the Parcelot API resource response exceeds the %d byte limit", MaxResourceBytes)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return RawResponse{}, fmt.Errorf("the Parcelot API returned status %d: %s", res.StatusCode, c.redact(errorDetailWithToken(data, c.token)))
	}
	if c.token != "" {
		data = bytes.ReplaceAll(data, []byte(c.token), []byte("[redacted]"))
	}
	return RawResponse{Status: res.StatusCode, ContentType: res.Header.Get("Content-Type"), Body: data}, nil
}

func errorDetail(data []byte) string {
	text := boundedLine(rawErrorDetail(data), 300)
	if text == "" {
		return "empty error response"
	}
	return text
}

func errorDetailWithToken(data []byte, token string) string {
	if token == "" {
		return errorDetail(data)
	}
	text := boundedLine(strings.ReplaceAll(rawErrorDetail(data), token, "[redacted]"), 300)
	if text == "" {
		return "empty error response"
	}
	return text
}

func rawErrorDetail(data []byte) string {
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &body) == nil && strings.TrimSpace(body.Error.Message) != "" {
		return body.Error.Message
	}
	return string(data)
}

func boundedLine(value string, max int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if len(value) > max {
		return value[:max] + "..."
	}
	return value
}

func (c *Client) redact(value string) string {
	if c.token == "" {
		return value
	}
	return strings.ReplaceAll(value, c.token, "[redacted]")
}

func redactJSONStrings(value any, token string) {
	if token == "" {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		cleaned := make(map[string]any, len(typed))
		for key, item := range typed {
			cleaned[strings.ReplaceAll(key, token, "[redacted]")] = redactJSONValue(item, token)
		}
		for key := range typed {
			delete(typed, key)
		}
		for key, item := range cleaned {
			typed[key] = item
		}
	case []any:
		for i, item := range typed {
			typed[i] = redactJSONValue(item, token)
		}
	}
}

func redactJSONValue(value any, token string) any {
	switch typed := value.(type) {
	case string:
		return strings.ReplaceAll(typed, token, "[redacted]")
	case map[string]any:
		cleaned := make(map[string]any, len(typed))
		for key, item := range typed {
			cleaned[strings.ReplaceAll(key, token, "[redacted]")] = redactJSONValue(item, token)
		}
		return cleaned
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = redactJSONValue(item, token)
		}
		return out
	default:
		return value
	}
}
