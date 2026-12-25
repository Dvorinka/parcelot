package api

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// appendVary adds cache-varying header tokens without duplicating existing
// values set by CORS or the gzip middleware.
func appendVary(c *gin.Context, tokens ...string) {
	existing := strings.Join(c.Writer.Header().Values("Vary"), ",")
	parts := make([]string, 0, len(tokens)+2)
	seen := map[string]bool{}
	for _, raw := range append([]string{existing}, tokens...) {
		for _, part := range strings.Split(raw, ",") {
			token := strings.TrimSpace(part)
			if token == "" || seen[strings.ToLower(token)] {
				continue
			}
			seen[strings.ToLower(token)] = true
			parts = append(parts, token)
		}
	}
	if len(parts) > 0 {
		c.Header("Vary", strings.Join(parts, ", "))
	}
}

func etagMatches(header, etag string) bool {
	for _, raw := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(raw)
		if candidate == "*" {
			return true
		}
		candidate = strings.TrimSpace(strings.TrimPrefix(candidate, "W/"))
		if candidate == etag {
			return true
		}
	}
	return false
}

// stripVolatileETagFields removes response metadata that changes on every
// request without changing the substantive payload, so conditional GETs can
// revalidate to 304 instead of missing on timestamps.
func stripVolatileETagFields(v any) {
	switch value := v.(type) {
	case map[string]any:
		delete(value, "generated_at")
		for _, child := range value {
			stripVolatileETagFields(child)
		}
	case []any:
		for _, child := range value {
			stripVolatileETagFields(child)
		}
	}
}

func etagForJSON(raw []byte) string {
	canonical := raw
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err == nil {
		stripVolatileETagFields(decoded)
		if cleaned, err := json.Marshal(decoded); err == nil {
			canonical = cleaned
		}
	}
	sum := sha256.Sum256(canonical)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// writeJSONETag serves a JSON GET response with a strong content-derived ETag
// and conditional 304 revalidation. Responses stay private per authenticated
// user and are revalidated on every reuse.
func writeJSONETag(c *gin.Context, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": gin.H{"code": "internal_error", "message": "internal server error"},
		})
		return
	}
	etag := etagForJSON(raw)
	c.Header("ETag", etag)
	c.Header("Cache-Control", "private, no-cache")
	appendVary(c, "Accept-Encoding", "Cookie", "Authorization")
	if raw := c.GetHeader("If-None-Match"); raw != "" && etagMatches(raw, etag) {
		c.Status(http.StatusNotModified)
		c.Writer.WriteHeaderNow()
		return
	}
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Status(http.StatusOK)
	_, _ = c.Writer.Write(raw)
}

type csvRowWriter interface {
	Write([]string) error
}

// streamCSV writes a CSV export directly to the response, flushing in bounded
// intervals so large exports never build a full in-memory copy.
func streamCSV(c *gin.Context, filename string, header []string, rows func(csvRowWriter) error) {
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(filename))
	c.Header("Cache-Control", "private, no-store")
	c.Status(http.StatusOK)
	w := csv.NewWriter(c.Writer)
	if err := w.Write(header); err != nil {
		return
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return
	}
	flush := func() {
		if f, ok := c.Writer.(http.Flusher); ok {
			f.Flush()
		}
	}
	flush()
	counting := &flushCountingWriter{w: w, flush: flush}
	if err := rows(counting); err != nil {
		return
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return
	}
	flush()
}

// flushCountingWriter triggers a response flush every few rows during CSV
// streaming so intermediaries receive data incrementally.
type flushCountingWriter struct {
	w     *csv.Writer
	flush func()
	count int
}

func (w *flushCountingWriter) Write(record []string) error {
	if err := w.w.Write(record); err != nil {
		return err
	}
	w.count++
	if w.count%64 == 0 {
		w.w.Flush()
		if err := w.w.Error(); err != nil {
			return err
		}
		w.flush()
	}
	return nil
}
