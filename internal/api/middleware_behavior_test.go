package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGzipMiddlewarePreservesHandlerHeadersAndStreams(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	router := gin.New()
	router.Use(s.sentryRecovery(), s.securityHeaders(), s.gzipMiddleware())
	router.GET("/json", func(c *gin.Context) {
		c.Header("Cache-Control", "private, max-age=60")
		c.Data(http.StatusOK, "application/json", []byte(`{"message":"`+strings.Repeat("x", 4096)+`"}`))
	})
	router.GET("/stream", func(c *gin.Context) {
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.Header("Cache-Control", "private, no-store")
		_, _ = c.Writer.WriteString("first-chunk;")
		c.Writer.Flush()
		_, _ = c.Writer.Write([]byte(strings.Repeat("second-chunk;", 200)))
	})
	router.GET("/download", func(c *gin.Context) {
		c.Header("Cache-Control", "private, no-store")
		c.Header("Content-Disposition", `attachment; filename="report.csv"`)
		c.Data(http.StatusOK, "text/csv; charset=utf-8", []byte("id,value\n1,"+strings.Repeat("v", 2048)+"\n"))
	})
	router.GET("/panic", func(*gin.Context) { panic("boom") })

	// Large JSON compresses, while the handler's Cache-Control survives.
	req := httptest.NewRequest(http.MethodGet, "/json", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip JSON status=%d encoding=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if rec.Header().Get("Cache-Control") != "private, max-age=60" {
		t.Fatalf("handler Cache-Control lost: %q", rec.Header().Get("Cache-Control"))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip body: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil || !strings.HasPrefix(string(plain), `{"message":"`) {
		t.Fatalf("decoded gzip JSON = %q err=%v", string(plain)[:20], err)
	}
	if !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "accept-encoding") {
		t.Fatalf("missing Vary Accept-Encoding: %q", rec.Header().Get("Vary"))
	}

	// Streaming after Flush must not switch to gzip mid-stream.
	req = httptest.NewRequest(http.MethodGet, "/stream", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("flushed stream gained Content-Encoding %q", rec.Header().Get("Content-Encoding"))
	}
	if !strings.HasPrefix(rec.Body.String(), "first-chunk;") || !strings.Contains(rec.Body.String(), "second-chunk;") {
		t.Fatalf("stream body = %q", rec.Body.String()[:60])
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("stream Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	// Download attachment headers survive compression.
	req = httptest.NewRequest(http.MethodGet, "/download", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Disposition") == "" || rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("download headers lost: disposition=%q cache=%q", rec.Header().Get("Content-Disposition"), rec.Header().Get("Cache-Control"))
	}

	// Handler panic becomes 500 without escaping or corrupting gzip framing.
	req = httptest.NewRequest(http.MethodGet, "/panic", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status = %d, want 500", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") == "gzip" && rec.Body.Len() > 0 {
		if _, err := gzip.NewReader(rec.Body); err != nil {
			t.Fatalf("panic response carried invalid gzip framing: %v", err)
		}
	}
}

func TestGzipMiddlewareHEADReturnsHeadersWithoutBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	router := gin.New()
	router.Use(s.sentryRecovery(), s.securityHeaders(), s.gzipMiddleware())
	router.GET("/data", func(c *gin.Context) {
		c.Data(http.StatusOK, "application/json", []byte(`{"data":"`+strings.Repeat("y", 2048)+`"}`))
	})
	srv := httptest.NewServer(router)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodHead, srv.URL+"/data", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("HEAD status=%d body=%d bytes", resp.StatusCode, len(body))
	}
}
