package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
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

var generatedAtJSONKey = []byte(`"generated_at":`)

// etagForJSON hashes the compact JSON produced by encoding/json while replacing
// string values of the volatile generated_at field with empty strings. This
// keeps conditional GET ETags stable across timestamp-only changes without
// decoding and re-encoding the whole response.
func etagForJSON(raw []byte) string {
	h := sha256.New()
	last := 0
	searchFrom := 0
	for {
		rel := bytes.Index(raw[searchFrom:], generatedAtJSONKey)
		if rel < 0 {
			break
		}
		idx := searchFrom + rel
		pos := idx + len(generatedAtJSONKey)
		for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\n' || raw[pos] == '\r') {
			pos++
		}
		if pos >= len(raw) || raw[pos] != '"' {
			searchFrom = idx + len(generatedAtJSONKey)
			continue
		}
		end := pos + 1
		escaped := false
		for end < len(raw) {
			ch := raw[end]
			end++
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				break
			}
		}
		if end > len(raw) || raw[end-1] != '"' {
			searchFrom = idx + len(generatedAtJSONKey)
			continue
		}
		_, _ = h.Write(raw[last:pos])
		_, _ = h.Write([]byte(`""`))
		last = end
		searchFrom = end
	}
	_, _ = h.Write(raw[last:])
	return `"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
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
	if c.Request.Method == http.MethodHead {
		return
	}
	_, _ = c.Writer.Write(raw)
}

type csvRowWriter interface {
	Write([]string) error
}

// streamCSV writes a CSV export directly to the response, flushing in bounded
// intervals so large exports never build a full in-memory copy. A row callback
// error still flushes buffered rows and is surfaced through Gin errors and logs
// because the HTTP status may already be committed once streaming starts.
func streamCSV(c *gin.Context, filename string, header []string, rows func(csvRowWriter) error) {
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename="+strconv.Quote(filename))
	c.Header("Cache-Control", "private, no-store")
	c.Status(http.StatusOK)
	w := csv.NewWriter(c.Writer)
	flush := func() {
		if f, ok := c.Writer.(http.Flusher); ok {
			f.Flush()
		}
	}
	finish := func(err error) {
		w.Flush()
		if writeErr := w.Error(); writeErr != nil && err == nil {
			err = writeErr
		}
		flush()
		if err != nil {
			_ = c.Error(err)
			zap.L().Error("csv export stream failed", zap.String("filename", filename), zap.Error(err))
		}
	}
	if err := w.Write(header); err != nil {
		finish(err)
		return
	}
	finish(nil)
	counting := &flushCountingWriter{w: w, flush: flush}
	if err := rows(counting); err != nil {
		finish(err)
		return
	}
	finish(nil)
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
