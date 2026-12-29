package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/taxonomy"
)

func TestLookupCWETaxonomy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}
	router := gin.New()
	router.GET("/taxonomy/cwe", s.lookupCWETaxonomy)

	req := httptest.NewRequest(http.MethodGet, "/taxonomy/cwe?q=CWE-79&limit=3", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Entries []taxonomy.Entry  `json:"entries"`
		Count   int               `json:"count"`
		Total   int               `json:"total"`
		Sources []taxonomy.Source `json:"sources"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count == 0 || len(body.Entries) == 0 || body.Entries[0].ID != "CWE-79" {
		t.Fatalf("unexpected entries: %+v", body.Entries)
	}
	if body.Total != taxonomy.Count() || len(body.Sources) != 1 || body.Sources[0].LicenseURL == "" {
		t.Fatalf("unexpected provenance: total=%d sources=%+v", body.Total, body.Sources)
	}

	bad := httptest.NewRequest(http.MethodGet, "/taxonomy/cwe?limit=999", nil)
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, bad)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit status = %d, want 400", badRec.Code)
	}
}
