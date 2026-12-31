package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/dvorinka/parcelot/internal/shield"
	"github.com/dvorinka/parcelot/internal/store"
)

type shieldEventInput struct {
	Schema         string    `json:"schema"`
	OccurredAt     time.Time `json:"occurred_at"`
	Manager        string    `json:"manager"`
	Ecosystem      string    `json:"ecosystem"`
	PackageName    string    `json:"package_name"`
	PackageVersion string    `json:"package_version"`
	PURL           string    `json:"purl"`
	Decision       string    `json:"decision"`
	Reason         string    `json:"reason"`
	Signals        []string  `json:"signals"`
	Source         string    `json:"source"`
	Offline        bool      `json:"offline"`
	FailOpen       bool      `json:"fail_open"`
	Override       bool      `json:"override"`
	PolicyFile     string    `json:"policy_file"`
	ClientVersion  string    `json:"client_version"`
}

func validateShieldEvent(in shieldEventInput) error {
	if in.Schema != "" && in.Schema != shield.AuditSchema {
		return errors.New("unsupported shield event schema")
	}
	if strings.TrimSpace(in.Manager) == "" || len(in.Manager) > 64 {
		return errors.New("manager is required (1-64 characters)")
	}
	if strings.TrimSpace(in.Ecosystem) == "" || len(in.Ecosystem) > 32 {
		return errors.New("ecosystem is required (1-32 characters)")
	}
	if strings.TrimSpace(in.PackageName) == "" || len(in.PackageName) > 214 {
		return errors.New("package_name is required (1-214 characters)")
	}
	if len(in.PackageVersion) > 128 {
		return errors.New("package_version is too long")
	}
	if strings.TrimSpace(in.PURL) == "" || len(in.PURL) > 512 || strings.ContainsAny(in.PURL, " \t\r\n\x00") {
		return errors.New("purl is required (1-512 characters without whitespace)")
	}
	switch strings.ToLower(strings.TrimSpace(in.Decision)) {
	case shield.DecisionAllow, shield.DecisionWarn, shield.DecisionBlock:
	default:
		return errors.New("decision must be allow, warn or block")
	}
	if len(in.Reason) > 1000 || strings.ContainsRune(in.Reason, 0) {
		return errors.New("reason must be at most 1000 characters")
	}
	if len(in.Signals) > 32 {
		return errors.New("at most 32 signals are allowed")
	}
	for _, signal := range in.Signals {
		if len(signal) > 128 || strings.ContainsAny(signal, "\x00\r\n") {
			return errors.New("signal ids must be at most 128 single-line characters")
		}
	}
	if len(in.Source) > 64 || len(in.PolicyFile) > 512 || len(in.ClientVersion) > 128 {
		return errors.New("event source, policy_file or client_version is too long")
	}
	return nil
}

// recordShieldEvent records one install-gate decision as an audit event. It is
// called only by the local `parcelot shield` CLI; package execution never
// happens in parcelot-api.
func (s *Server) recordShieldEvent(c *gin.Context) {
	user, _ := currentUser(c)
	var in shieldEventInput
	if err := c.ShouldBindJSON(&in); err != nil {
		fail(c, http.StatusBadRequest, "invalid_json", "request body must be a valid shield event json object")
		return
	}
	if err := validateShieldEvent(in); err != nil {
		fail(c, http.StatusBadRequest, "invalid_shield_event", err.Error())
		return
	}
	occurred := in.OccurredAt
	if occurred.IsZero() {
		occurred = time.Now().UTC()
	}
	meta := map[string]any{
		"manager": in.Manager, "ecosystem": in.Ecosystem, "package_name": in.PackageName,
		"package_version": in.PackageVersion, "decision": strings.ToLower(in.Decision),
		"reason": in.Reason, "signals": nonNilStrings(in.Signals), "source": in.Source,
		"offline": in.Offline, "fail_open": in.FailOpen, "override": in.Override,
		"policy_file": in.PolicyFile, "client_version": in.ClientVersion,
		"occurred_at": occurred.UTC().Format(time.RFC3339Nano),
	}
	s.Store.AuditWithMeta(c.Request.Context(), user.OrgID, &user.ID, "shield.decision", in.PURL, meta)
	c.JSON(http.StatusCreated, gin.H{
		"ok": true, "action": "shield.decision", "subject": in.PURL,
		"decision": strings.ToLower(in.Decision),
	})
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return append([]string{}, values...)
}

// listShieldEvents returns shield.decision audit rows bounded by the normal
// audit filter semantics, with org-wide decision summary counts.
func (s *Server) listShieldEvents(c *gin.Context) {
	user, _ := currentUser(c)
	limit, offset, ok := boundedPageParams(c, 100, 200)
	if !ok {
		return
	}
	decision := strings.ToLower(strings.TrimSpace(c.Query("decision")))
	switch decision {
	case "", shield.DecisionAllow, shield.DecisionWarn, shield.DecisionBlock:
	default:
		fail(c, http.StatusBadRequest, "invalid_decision", "decision must be allow, warn or block")
		return
	}
	events, total, err := s.Store.AuditEvents(c.Request.Context(), user.OrgID, store.AuditFilter{
		Action: "shield.decision", Query: c.Query("q"), Subject: c.Query("subject"),
		MetadataDecision: decision, Limit: limit, Offset: offset,
	})
	if err != nil {
		s.internalError(c, err)
		return
	}
	summary, err := s.Store.ShieldEventSummary(c.Request.Context(), user.OrgID)
	if err != nil {
		s.internalError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"events":  events,
		"summary": summary,
		"page":    gin.H{"limit": limit, "offset": offset, "total": total},
	})
}
