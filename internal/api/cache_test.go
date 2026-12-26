package api

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestEtagForJSONIgnoresGeneratedAtAndPreservesEscapedContent(t *testing.T) {
	a := etagForJSON([]byte(`{"portfolio":{"generated_at":"2026-12-25T00:00:00Z"},"summary":"stamp"}`))
	b := etagForJSON([]byte(`{"portfolio":{"generated_at":"2026-12-25T00:00:01Z"},"summary":"stamp"}`))
	if a != b {
		t.Fatalf("etag changed with generated_at: %s != %s", a, b)
	}
	c := etagForJSON([]byte(`{"portfolio":{"generated_at":"2026-12-25T00:00:00Z"},"summary":"escaped \"generated_at\": inside"}`))
	if c == a {
		t.Fatal("etag ignored substantive escaped string change")
	}
	if got := etagForJSON([]byte(`{"summary":"escaped \"generated_at\": inside"}`)); got == "" {
		t.Fatal("missing etag for payload containing escaped key text")
	}
}

func TestWriteJSONETagReturns304OnMatchingETag(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	payload := gin.H{"overview": gin.H{"projects": 2}, "generated_at": "2026-12-25T00:00:00Z"}
	writeJSONETag(c, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag header")
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-cache") {
		t.Fatalf("Cache-Control = %q, want revalidation", rec.Header().Get("Cache-Control"))
	}
	firstBody := rec.Body.String()

	rec304 := httptest.NewRecorder()
	c304, _ := gin.CreateTestContext(rec304)
	c304.Request = httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	c304.Request.Header.Set("If-None-Match", "W/"+etag)
	writeJSONETag(c304, gin.H{"overview": gin.H{"projects": 2}, "generated_at": "2026-12-25T00:00:01Z"})
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", rec304.Code)
	}
	if rec304.Body.Len() != 0 {
		t.Fatalf("304 body = %q, want empty", rec304.Body.String())
	}
	if rec304.Header().Get("ETag") != etag {
		t.Fatalf("304 ETag = %q, want %q", rec304.Header().Get("ETag"), etag)
	}
	if firstBody == "" {
		t.Fatal("first response body is empty")
	}

	recOther := httptest.NewRecorder()
	cOther, _ := gin.CreateTestContext(recOther)
	cOther.Request = httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	cOther.Request.Header.Set("If-None-Match", `"stale"`)
	writeJSONETag(cOther, payload)
	if recOther.Code != http.StatusOK {
		t.Fatalf("stale ETag status = %d, want 200", recOther.Code)
	}
	if recOther.Body.String() != firstBody {
		t.Fatalf("revalidated body changed: %q vs %q", recOther.Body.String(), firstBody)
	}
}

func TestWriteJSONETagHEADReturnsHeadersAndEmptyBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	payload := gin.H{"overview": gin.H{"projects": 2}, "generated_at": "2026-12-25T00:00:00Z"}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodHead, "/api/v1/overview", nil)
	writeJSONETag(c, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body = %q, want empty", rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("HEAD missing ETag header")
	}
	if cacheControl := rec.Header().Get("Cache-Control"); !strings.Contains(cacheControl, "private") || !strings.Contains(cacheControl, "no-cache") {
		t.Fatalf("HEAD Cache-Control = %q, want private, no-cache", cacheControl)
	}
	vary := strings.ToLower(rec.Header().Get("Vary"))
	for _, token := range []string{"accept-encoding", "cookie", "authorization"} {
		if !strings.Contains(vary, token) {
			t.Fatalf("HEAD Vary = %q, missing %s", rec.Header().Get("Vary"), token)
		}
	}

	rec304 := httptest.NewRecorder()
	c304, _ := gin.CreateTestContext(rec304)
	c304.Request = httptest.NewRequest(http.MethodHead, "/api/v1/overview", nil)
	c304.Request.Header.Set("If-None-Match", etag)
	writeJSONETag(c304, payload)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("HEAD matching ETag status = %d, want 304", rec304.Code)
	}
	if rec304.Body.Len() != 0 {
		t.Fatalf("HEAD 304 body = %q, want empty", rec304.Body.String())
	}
	if rec304.Header().Get("ETag") != etag {
		t.Fatalf("HEAD 304 ETag = %q, want %q", rec304.Header().Get("ETag"), etag)
	}
	if rec304.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("HEAD 304 Cache-Control = %q", rec304.Header().Get("Cache-Control"))
	}
	if rec304.Header().Get("Vary") == "" {
		t.Fatal("HEAD 304 missing Vary header")
	}
}

func TestStreamCSVCallbackErrorFlushesRowsAndSurfacesError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/audit-events?format=csv", nil)
	streamCSV(c, "audit-events.csv", []string{"id", "subject"}, func(w csvRowWriter) error {
		if err := w.Write([]string{"row-1", "buffered row"}); err != nil {
			return err
		}
		return context.Canceled
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 because streaming already started", rec.Code)
	}
	parsed, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse streamed CSV after callback error: %v", err)
	}
	if len(parsed) != 2 || parsed[1][0] != "row-1" || parsed[1][1] != "buffered row" {
		t.Fatalf("buffered row was lost after callback error: %v", parsed)
	}
	if len(c.Errors) == 0 || !strings.Contains(c.Errors.String(), "context canceled") {
		t.Fatalf("callback error was swallowed: errors=%v", c.Errors)
	}
}

func TestStreamCSVWritesRowsDirectly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/findings?format=csv", nil)
	streamCSV(c, "findings.csv", []string{"id", "summary"}, func(w csvRowWriter) error {
		for i := 0; i < 70; i++ {
			if err := w.Write([]string{"GHSA-test", "quoted, value"}); err != nil {
				return err
			}
		}
		return nil
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "findings.csv") {
		t.Fatalf("missing attachment header: %q", rec.Header().Get("Content-Disposition"))
	}
	parsed, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse streamed CSV: %v", err)
	}
	if len(parsed) != 71 || parsed[1][1] != "quoted, value" {
		t.Fatalf("unexpected CSV rows: %d %v", len(parsed), parsed[1])
	}
}
