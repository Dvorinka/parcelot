package pqc

// ComplianceDisclaimer is attached to every regulatory profile scorecard.
const ComplianceDisclaimer = "Informational engineering mapping only; not legal or compliance advice."

// ComplianceProfileResult summarizes readiness of a CBOMDocument against one
// post-quantum transition framework.
type ComplianceProfileResult struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Authority       string   `json:"authority"`
	Status          string   `json:"status"` // ready | action_needed | critical | no_data
	ScorePercent    int      `json:"score_percent"`
	BlockingAssets  int      `json:"blocking_assets"`
	ReviewAssets    int      `json:"review_assets"`
	TargetMilestone int      `json:"target_milestone_year"`
	Findings        []string `json:"findings"`
	Disclaimer      string   `json:"disclaimer"`
}

// ComplianceScorecard bundles all supported post-quantum framework mappings.
type ComplianceScorecard struct {
	Disclaimer string                    `json:"disclaimer"`
	Profiles   []ComplianceProfileResult `json:"profiles"`
}

// EvaluateComplianceProfiles maps CBOM asset classifications against
// NIST IR 8547, CNSA 2.0, BSI TR-02102, EU NIS2/ENISA, and EU CRA crypto criteria.
func EvaluateComplianceProfiles(doc CBOMDocument) ComplianceScorecard {
	defs := []struct {
		id, name, authority string
		target              int
		strictGrover        bool
	}{
		{"nist-ir-8547", "NIST IR 8547", "NIST", 2030, false},
		{"cnsa-2.0", "CNSA 2.0", "NSA", 2030, true},
		{"bsi-tr-02102", "BSI TR-02102", "BSI", 2031, true},
		{"eu-nis2-enisa", "EU NIS2 / ENISA PQC", "ENISA", 2030, false},
		{"eu-cra-crypto", "EU CRA Cryptography", "European Commission", 2027, false},
	}
	results := make([]ComplianceProfileResult, 0, len(defs))
	for _, d := range defs {
		r := ComplianceProfileResult{
			ID:              d.id,
			Name:            d.name,
			Authority:       d.authority,
			TargetMilestone: d.target,
			Findings:        []string{},
			Disclaimer:      ComplianceDisclaimer,
		}
		total := doc.Summary.TotalAssets
		if total == 0 {
			r.Status = "no_data"
			r.ScorePercent = 0
			r.Findings = append(r.Findings, "No CBOM snapshot recorded yet; run POST /api/v1/pqc/cbom/scan.")
			results = append(results, r)
			continue
		}
		r.BlockingAssets = doc.Summary.WeakClassical
		r.ReviewAssets = doc.Summary.QuantumVulnerableShor
		if d.strictGrover {
			r.ReviewAssets += doc.Summary.GroverReduced
		}
		if doc.Summary.WeakClassical > 0 {
			r.Findings = append(r.Findings, "Classical weak primitives (MD5/SHA-1/DES/RC4/short RSA/TLS<1.2/alg=none) require immediate removal.")
		}
		if doc.Summary.QuantumVulnerableShor > 0 {
			r.Findings = append(r.Findings, "Shor-vulnerable asymmetric assets require hybrid X25519MLKEM768 or FIPS 204/205 migration planning.")
		}
		if d.strictGrover && doc.Summary.GroverReduced > 0 {
			r.Findings = append(r.Findings, "Symmetric 128-bit assets should upgrade to 256-bit parameters for this profile.")
		}
		weightedPass := doc.Summary.QuantumSafe*100 + doc.Summary.GroverReduced*60
		if d.strictGrover {
			weightedPass = doc.Summary.QuantumSafe * 100
		}
		r.ScorePercent = weightedPass / total
		switch {
		case doc.Summary.WeakClassical > 0:
			r.Status = "critical"
		case doc.Summary.QuantumVulnerableShor > 0 || (d.strictGrover && doc.Summary.GroverReduced > 0):
			r.Status = "action_needed"
		default:
			r.Status = "ready"
		}
		results = append(results, r)
	}
	return ComplianceScorecard{
		Disclaimer: ComplianceDisclaimer,
		Profiles:   results,
	}
}
