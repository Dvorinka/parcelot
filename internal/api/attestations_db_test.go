//go:build dbtest

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/dvorinka/parcelot/internal/config"
	"github.com/dvorinka/parcelot/internal/policy"
	"github.com/dvorinka/parcelot/internal/secrets"
	"github.com/dvorinka/parcelot/internal/store"
)

func TestAttestationVerifyAndPolicyGateDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	pw := "parcelot-attest-owner-1234"
	owner := seedAuthOrgUser(t, st, ctx, pw)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development", SessionTTL: time.Hour, PublicBaseURL: "http://localhost:18080"}, st, cipher, zap.NewNop(), nil)
	cookie := sessionCookieFromLogin(t, srv, owner.Email, pw)

	proj, err := st.UpsertProject(ctx, store.Project{
		OrgID:         owner.OrgID,
		Slug:          "attest-" + uuid.NewString()[:8],
		Name:          "attest-app",
		Provider:      "git",
		RepoFullName:  "example/attest-app",
		RepoURL:       "https://example.invalid/attest-app.git",
		DefaultBranch: "main",
		Status:        "active",
	})
	if err != nil {
		t.Fatal(err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	signedDigest := "sha256:" + strings.Repeat("1", 64)
	unsignedDigest := "sha256:" + strings.Repeat("2", 64)

	payload, _ := json.Marshal(map[string]any{
		"critical": map[string]any{
			"type":  "cosign container image signature",
			"image": map[string]any{"docker-manifest-digest": signedDigest},
		},
	})
	sum := sha256.Sum256(payload)
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, sum[:])

	verifyRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/attestations/verify", map[string]any{
		"subject_type":     "image",
		"subject_ref":      "ghcr.io/example/attest-app:1.0.0",
		"subject_digest":   signedDigest,
		"cosign_signature": base64.StdEncoding.EncodeToString(sig),
		"cosign_payload":   string(payload),
		"public_key_pem":   pubPEM,
	}, nil, cookie)
	if verifyRec.Code != http.StatusCreated {
		t.Fatalf("verify signed status=%d body=%s", verifyRec.Code, verifyRec.Body.String())
	}
	var verifyBody struct {
		Attestation store.ArtifactAttestation `json:"attestation"`
	}
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &verifyBody); err != nil {
		t.Fatal(err)
	}
	if verifyBody.Attestation.Status != "verified" {
		t.Fatalf("signed status=%q, want verified", verifyBody.Attestation.Status)
	}

	// Verify list endpoints return persisted attestation.
	listRec := doJSONRequest(srv, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/attestations", nil, nil, cookie)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), signedDigest) {
		t.Fatalf("project attestations list=%d %s", listRec.Code, listRec.Body.String())
	}

	// Cross-tenant isolation.
	other := seedAuthOrgUser(t, st, ctx, pw)
	otherCookie := sessionCookieFromLogin(t, srv, other.Email, pw)
	orgListOther := doJSONRequest(srv, http.MethodGet, "/api/v1/attestations", nil, nil, otherCookie)
	if orgListOther.Code != http.StatusOK || strings.Contains(orgListOther.Body.String(), signedDigest) {
		t.Fatalf("other org saw attestation: %d %s", orgListOther.Code, orgListOther.Body.String())
	}

	// Policy gate: require verified provenance passes signed image, fails unsigned image.
	pol := policy.Default()
	pol.RequireVerifiedProvenance = true
	if _, err := st.UpsertOrgPolicy(ctx, owner.OrgID, pol, &owner.ID); err != nil {
		t.Fatal(err)
	}
	evPass, resPass, err := srv.evaluateAndPersistPolicy(ctx, owner.OrgID, proj.ID, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if resPass.Verdict != "pass" || evPass.Verdict != "pass" {
		t.Fatalf("signed image policy verdict=%q violations=%+v, want pass", resPass.Verdict, resPass.Violations)
	}

	// Record unsigned image attestation and verify gate fails closed.
	unsignedRec := doJSONRequest(srv, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/attestations/verify", map[string]any{
		"subject_type":   "image",
		"subject_ref":    "ghcr.io/example/unsigned:1.0.0",
		"subject_digest": unsignedDigest,
	}, nil, cookie)
	if unsignedRec.Code != http.StatusCreated {
		t.Fatalf("verify unsigned status=%d body=%s", unsignedRec.Code, unsignedRec.Body.String())
	}
	_, resFail, err := srv.evaluateAndPersistPolicy(ctx, owner.OrgID, proj.ID, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if resFail.Verdict != "fail" {
		t.Fatalf("unsigned image policy verdict=%q, want fail", resFail.Verdict)
	}
}
