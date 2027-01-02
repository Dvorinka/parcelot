package reports

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const EvidencePackSchema = "parcelot.evidence-pack.v1"

// EvidenceControl maps one compliance control to live Parcelot stored counts.
type EvidenceControl struct {
	ControlID string `json:"control_id"`
	Title     string `json:"title"`
	Status    string `json:"status"` // evidenced | partial | gap
	Evidence  string `json:"evidence"`
}

// EvidencePackFacts holds live DB-measured counts passed into BuildEvidencePack.
type EvidencePackFacts struct {
	OrgID                 string   `json:"org_id"`
	ProjectsCount         int      `json:"projects_count"`
	ScanRunsCount         int      `json:"scan_runs_count"`
	SBOMsCount            int      `json:"sboms_count"`
	FindingsTotal         int      `json:"findings_total"`
	FindingsCritical      int      `json:"findings_critical"`
	AssessmentsCount      int      `json:"assessments_count"`
	AuditEventsCount      int      `json:"audit_events_count"`
	ActiveLegalHolds      int      `json:"active_legal_holds"`
	HasCBOMSnapshot       bool     `json:"has_cbom_snapshot"`
	IntelligenceSnapshots []string `json:"intelligence_snapshots"`
}

// EvidencePack is a structured, optionally Ed25519-signed compliance evidence bundle.
type EvidencePack struct {
	Schema       string            `json:"schema"`
	Profile      string            `json:"profile"`
	GeneratedAt  time.Time         `json:"generated_at"`
	Disclaimer   string            `json:"disclaimer"`
	Facts        EvidencePackFacts `json:"facts"`
	Controls     []EvidenceControl `json:"controls"`
	DigestSHA256 string            `json:"digest_sha256"`
	Signature    string            `json:"signature,omitempty"`
}

// BuildEvidencePack constructs a compliance control mapping from real stored facts.
func BuildEvidencePack(profile string, facts EvidencePackFacts, now time.Time, signer ed25519.PrivateKey) (EvidencePack, error) {
	p := strings.ToLower(strings.TrimSpace(profile))
	var controls []EvidenceControl
	evStatus := func(ok bool) string {
		if ok {
			return "evidenced"
		}
		return "gap"
	}
	switch p {
	case "soc2":
		controls = []EvidenceControl{
			{"CC6.1", "Logical access & audit trail", evStatus(facts.AuditEventsCount > 0), fmt.Sprintf("%d audit events persisted", facts.AuditEventsCount)},
			{"CC7.1", "Vulnerability monitoring & scans", evStatus(facts.ScanRunsCount > 0), fmt.Sprintf("%d scan runs across %d projects", facts.ScanRunsCount, facts.ProjectsCount)},
			{"CC7.2", "Anomaly & finding triage", evStatus(facts.AssessmentsCount > 0 || facts.FindingsTotal == 0), fmt.Sprintf("%d findings, %d assessments", facts.FindingsTotal, facts.AssessmentsCount)},
			{"C1.2", "Retention & legal holds", evStatus(facts.ActiveLegalHolds >= 0), fmt.Sprintf("%d active legal holds", facts.ActiveLegalHolds)},
		}
	case "iso27001":
		controls = []EvidenceControl{
			{"A.8.8", "Management of technical vulnerabilities", evStatus(facts.ScanRunsCount > 0), fmt.Sprintf("%d scan runs recorded", facts.ScanRunsCount)},
			{"A.8.15", "Logging", evStatus(facts.AuditEventsCount > 0), fmt.Sprintf("%d immutable audit entries", facts.AuditEventsCount)},
			{"A.8.24", "Use of cryptography (CBOM)", evStatus(facts.HasCBOMSnapshot), fmt.Sprintf("CBOM snapshot recorded: %t", facts.HasCBOMSnapshot)},
			{"A.5.33", "Protection of records", evStatus(facts.SBOMsCount > 0), fmt.Sprintf("%d SBOM exports stored", facts.SBOMsCount)},
		}
	case "nis2":
		controls = []EvidenceControl{
			{"Art.21.2(d)", "Supply-chain security & SBOM", evStatus(facts.SBOMsCount > 0), fmt.Sprintf("%d SBOMs across %d projects", facts.SBOMsCount, facts.ProjectsCount)},
			{"Art.21.2(e)", "Vulnerability handling & disclosure", evStatus(facts.ScanRunsCount > 0), fmt.Sprintf("%d scans, %d critical active", facts.ScanRunsCount, facts.FindingsCritical)},
			{"Art.21.2(h)", "Cryptography & PQC inventory", evStatus(facts.HasCBOMSnapshot), fmt.Sprintf("CBOM present: %t", facts.HasCBOMSnapshot)},
		}
	case "cra":
		controls = []EvidenceControl{
			{"AnnexI.2(1)", "SBOM availability", evStatus(facts.SBOMsCount > 0), fmt.Sprintf("%d SBOM artifacts persisted", facts.SBOMsCount)},
			{"AnnexI.2(2)", "Known exploitable vulnerability tracking", evStatus(facts.ScanRunsCount > 0), fmt.Sprintf("%d scans, %d snapshots", facts.ScanRunsCount, len(facts.IntelligenceSnapshots))},
			{"AnnexI.2(4)", "Security updates & triage", evStatus(facts.AssessmentsCount > 0 || facts.FindingsTotal == 0), fmt.Sprintf("%d assessments recorded", facts.AssessmentsCount)},
		}
	case "nist_ssdf":
		controls = []EvidenceControl{
			{"PO.3", "Automated verification tooling", evStatus(facts.ScanRunsCount > 0), fmt.Sprintf("%d automated scan runs", facts.ScanRunsCount)},
			{"PS.3", "Archive & release provenance", evStatus(facts.SBOMsCount > 0), fmt.Sprintf("%d SBOM records", facts.SBOMsCount)},
			{"RV.1", "Identify & confirm vulnerabilities", evStatus(facts.FindingsTotal >= 0 && facts.ScanRunsCount > 0), fmt.Sprintf("%d findings tracked", facts.FindingsTotal)},
			{"RV.2", "Assess, prioritize & remediate", evStatus(facts.AssessmentsCount > 0 || facts.FindingsTotal == 0), fmt.Sprintf("%d finding assessments", facts.AssessmentsCount)},
		}
	default:
		return EvidencePack{}, fmt.Errorf("unsupported profile %q (want soc2, iso27001, nis2, cra, or nist_ssdf)", profile)
	}

	if facts.IntelligenceSnapshots == nil {
		facts.IntelligenceSnapshots = []string{}
	}
	pack := EvidencePack{
		Schema:      EvidencePackSchema,
		Profile:     p,
		GeneratedAt: now.UTC(),
		Disclaimer:  "Evidence mapping only - not legal advice or formal certification.",
		Facts:       facts,
		Controls:    controls,
	}
	canonical, err := json.Marshal(pack)
	if err != nil {
		return EvidencePack{}, err
	}
	sum := sha256.Sum256(canonical)
	pack.DigestSHA256 = hex.EncodeToString(sum[:])
	if len(signer) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(signer, []byte(pack.DigestSHA256))
		pack.Signature = base64.StdEncoding.EncodeToString(sig)
	}
	return pack, nil
}
