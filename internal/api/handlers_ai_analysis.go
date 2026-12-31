package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/dvorinka/parcelot/internal/ai"
	"github.com/dvorinka/parcelot/internal/egress"
	"github.com/dvorinka/parcelot/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const aiJobType = "ai.analysis"

var errNoFacts = errors.New("no eligible active findings for this draft")

type analysisInput struct {
	ProviderID      uuid.UUID  `json:"provider_id"`
	UseCase         ai.UseCase `json:"use_case"`
	IncludePackages bool       `json:"include_packages"`
}
type analysisJob struct {
	analysisInput
	Key         string    `json:"key"`
	RequestedBy uuid.UUID `json:"requested_by"`
}
type analysisContext struct {
	provider store.AIProvider
	request  ai.Request
	facts    []ai.Fact
	ids      []uuid.UUID
	key      string
}

func (s *Server) aiError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(c, 404, "not_found", "Project, provider or draft not found")
	case errors.Is(err, store.ErrAIDisabled), errors.Is(err, egress.ErrOfflineBlocked):
		fail(c, 403, "ai_disabled", err.Error())
	case errors.Is(err, store.ErrAIBudget):
		fail(c, 429, "ai_budget", err.Error())
	case errors.Is(err, store.ErrAIChanged), errors.Is(err, errNoFacts):
		fail(c, 409, "ai_context", err.Error())
	case errors.Is(err, errProviderKey):
		fail(c, 422, "provider_key_invalid", err.Error())
	default:
		s.internalError(c, err)
	}
}

func (s *Server) prepareAnalysis(ctx context.Context, org, project uuid.UUID, in analysisInput) (analysisContext, error) {
	var a analysisContext
	if _, err := s.Store.ProjectByID(ctx, org, project); err != nil {
		return a, err
	}
	p, err := s.Store.AIProviderByID(ctx, org, in.ProviderID)
	if err != nil {
		return a, err
	}
	if !p.Enabled {
		return a, store.ErrAIDisabled
	}
	policies, err := s.Store.AIProjectPolicies(ctx, org, project)
	if err != nil {
		return a, err
	}
	model, err := store.AIModel(policies, project, string(in.UseCase), p.Model)
	if err != nil {
		return a, err
	}
	rows, _, _, err := s.Store.PortfolioFindings(ctx, org, store.PortfolioFindingsFilter{ProjectID: &project, Limit: 50})
	if err != nil {
		return a, err
	}
	revision := p.UpdatedAt.UTC().Format(time.RFC3339Nano)
	for _, row := range rows {
		if !row.Active || row.ProjectID != project || ai.SafeIdentifier(row.VulnerabilityID) == "" {
			continue
		}
		f := ai.Fact{Ref: fmt.Sprintf("F%d", len(a.facts)+1), Advisory: row.VulnerabilityID, Ecosystem: ai.SafeIdentifier(row.Ecosystem), Severity: ai.SafeIdentifier(row.EffectiveSeverity), Reachability: ai.SafeIdentifier(row.Reachability), KEV: row.KEVExploited, EPSS: row.MaxEPSS}
		for _, source := range row.SourceKeys {
			if ai.SafeIdentifier(source) != "" {
				f.Sources = append(f.Sources, source)
			}
			if len(f.Sources) == 5 {
				break
			}
		}
		if in.UseCase == ai.UseCaseIntelAnalysis && len(f.Sources) == 0 && !f.KEV && f.EPSS == nil {
			continue
		}
		if in.IncludePackages {
			f.Package = ai.SafeIdentifier(row.PackageName)
			f.Version = ai.SafeIdentifier(row.PackageVersion)
			for _, v := range row.FixedVersions {
				if ai.SafeIdentifier(v) != "" {
					f.Fixed = append(f.Fixed, v)
				}
				if len(f.Fixed) == 3 {
					break
				}
			}
		}
		revision += row.ID.String() + row.ScanRunID.String()
		a.facts = append(a.facts, f)
		a.ids = append(a.ids, row.ID)
		if len(a.facts) == 5 {
			break
		}
	}
	if len(a.facts) == 0 {
		return a, errNoFacts
	}
	a.provider = p
	a.request, err = ai.BuildDraft(in.UseCase, model, a.facts)
	if err != nil {
		return a, err
	}
	a.key = ai.DraftKey(a.request, revision)
	return a, nil
}

func (s *Server) queueAIAnalysis(c *gin.Context) {
	user, _ := currentUser(c)
	project, err := uuid.Parse(c.Param("id"))
	var in analysisInput
	if err != nil || c.ShouldBindJSON(&in) != nil || in.ProviderID == uuid.Nil || !slices.Contains(ai.UseCases(), in.UseCase) {
		fail(c, 400, "invalid_analysis", "Choose a valid project, provider and use case")
		return
	}
	ctx := c.Request.Context()
	a, err := s.prepareAnalysis(ctx, user.OrgID, project, in)
	if err == nil {
		err = ai.CheckOffline(a.provider.BaseURL)
	}
	if err != nil {
		s.aiError(c, err)
		return
	}
	payload, err := json.Marshal(analysisJob{in, a.key, user.ID})
	if err != nil {
		s.internalError(c, err)
		return
	}
	job, err := s.Store.EnqueueJob(ctx, user.OrgID, &project, aiJobType, payload, 100)
	if err != nil {
		s.internalError(c, err)
		return
	}
	s.Store.AuditWithMeta(ctx, user.OrgID, &user.ID, "ai.analysis_requested", job.ID.String(), map[string]any{"project_id": project, "provider_id": in.ProviderID, "use_case": in.UseCase, "include_packages": in.IncludePackages})
	c.JSON(http.StatusAccepted, gin.H{"job_id": job.ID})
}

func (s *Server) performAIAnalysis(ctx context.Context, job store.Job) error {
	var in analysisJob
	if job.ProjectID == nil || json.Unmarshal(job.Payload, &in) != nil {
		return &jobCancellationError{msg: "invalid AI job"}
	}
	authorized, err := s.Store.CanRequestAI(ctx, job.OrgID, in.RequestedBy)
	if err != nil {
		return err
	}
	if !authorized {
		return cancelJobBecause("AI requester no longer authorized")
	}
	a, err := s.prepareAnalysis(ctx, job.OrgID, *job.ProjectID, in.analysisInput)
	if err != nil || a.key != in.Key {
		return &jobCancellationError{msg: "AI disabled or evidence changed. Request a new draft."}
	}
	draft, cached, err := s.Store.CachedDraft(ctx, job.OrgID, *job.ProjectID, in.ProviderID, a.key)
	if err != nil {
		return err
	}
	if !cached {
		_, err = s.callAI(ctx, a.provider, job.ProjectID, string(in.UseCase), a.request, func(text string) error {
			parsed, parseErr := ai.ParseDraft(text, a.facts)
			draft = parsed
			return parseErr
		})
		if errors.Is(err, errProvider) {
			return err
		}
		if err != nil {
			if errors.Is(err, store.ErrAIBudget) || errors.Is(err, ai.ErrInvalidDraft) || errors.Is(err, egress.ErrOfflineBlocked) {
				return &jobCancellationError{msg: err.Error()}
			}
			return &jobCancellationError{msg: "AI request stopped. Check provider and policy settings."}
		}
	}
	if _, err := s.Store.JobDraft(ctx, job, a.key); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err = s.Store.SaveDraft(ctx, job, a.provider, a.key, draft); err != nil {
		return err
	}
	s.Store.AuditWithMeta(ctx, job.OrgID, nil, "ai.analysis_completed", job.ID.String(), map[string]any{"cached": cached, "prompt_version": ai.PromptVersion, "model": a.request.Model})
	return nil
}

func (s *Server) getAIAnalysis(c *gin.Context) {
	user, _ := currentUser(c)
	project, pErr := uuid.Parse(c.Param("id"))
	id, err := uuid.Parse(c.Param("job_id"))
	if pErr != nil || err != nil {
		fail(c, 400, "invalid_id", "Project and job IDs must be UUIDs")
		return
	}
	ctx := c.Request.Context()
	job, err := s.Store.JobByID(ctx, user.OrgID, id)
	if err != nil {
		s.aiError(c, err)
		return
	}
	var in analysisJob
	if job.Type != aiJobType || job.ProjectID == nil || *job.ProjectID != project || json.Unmarshal(job.Payload, &in) != nil {
		s.aiError(c, store.ErrNotFound)
		return
	}
	result := gin.H{"status": job.Status, "use_case": in.UseCase, "job_id": id, "provider_id": in.ProviderID}
	if job.Status == "cancelled" {
		result["message"] = job.Error
	}
	if job.Status == "failed" {
		result["message"] = "Draft failed. Check the provider and retry."
	}
	if job.Status == "succeeded" {
		a, err := s.prepareAnalysis(ctx, user.OrgID, project, in.analysisInput)
		if err != nil || a.key != in.Key {
			result["status"] = "stale"
			result["message"] = "Evidence or settings changed. Request a new draft."
		} else {
			draft, err := s.Store.JobDraft(ctx, job, a.key)
			if err != nil {
				s.aiError(c, err)
				return
			}
			citations := []gin.H{}
			for i, f := range a.facts {
				if slices.Contains(draft.Citations, f.Ref) {
					citations = append(citations, gin.H{"ref": f.Ref, "finding_id": a.ids[i], "advisory": f.Advisory})
				}
			}
			result["artifact"] = gin.H{"body": draft.Body, "label": "AI-generated, not evidence", "model": a.request.Model, "prompt_version": ai.PromptVersion, "citations": citations}
		}
	}
	c.JSON(http.StatusOK, result)
}
