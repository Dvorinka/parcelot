package pqc

import "sort"

// PlannerDisclaimer clarifies regulatory references are planning aids, not legal advice.
const PlannerDisclaimer = "Regulatory mappings are planning guidance only - not legal advice."

// MigrationStep describes one ordered remediation step in a PQC migration plan.
type MigrationStep struct {
	Priority    int      `json:"priority"` // 1 (highest) .. 4
	AssetID     string   `json:"asset_id"`
	Algorithm   string   `json:"algorithm"`
	FilePath    string   `json:"file_path"`
	QuantumRisk string   `json:"quantum_risk"`
	Action      string   `json:"action"`
	Frameworks  []string `json:"frameworks"`
	TargetYear  int      `json:"target_year"`
}

// MigrationPlan is an ordered PQC migration roadmap built from a CBOMDocument.
type MigrationPlan struct {
	Disclaimer string          `json:"disclaimer"`
	Steps      []MigrationStep `json:"steps"`
	Summary    map[string]int  `json:"summary"`
}

// BuildMigrationPlan maps discovered cryptographic assets to prioritized migration
// steps referencing NIST IR 8547, CNSA 2.0, BSI TR-02102, and EU CRA readiness.
func BuildMigrationPlan(doc CBOMDocument) MigrationPlan {
	steps := make([]MigrationStep, 0, len(doc.Assets))
	counts := map[string]int{"p1_immediate": 0, "p2_high": 0, "p3_medium": 0, "p4_monitor": 0}

	for _, a := range doc.Assets {
		switch a.QuantumRisk {
		case RiskWeakClassical:
			counts["p1_immediate"]++
			steps = append(steps, MigrationStep{
				Priority:    1,
				AssetID:     a.ID,
				Algorithm:   a.Algorithm,
				FilePath:    a.FilePath,
				QuantumRisk: a.QuantumRisk,
				Action:      a.MigrationHint,
				Frameworks:  []string{"NIST IR 8547", "BSI TR-02102", "EU CRA"},
				TargetYear:  2027,
			})
		case RiskQuantumVulnerableShor:
			prio := 2
			year := 2030
			if a.Primitive == "kem" || a.Primitive == "tls" {
				counts["p2_high"]++
			} else {
				prio = 2
				year = 2033
				counts["p2_high"]++
			}
			steps = append(steps, MigrationStep{
				Priority:    prio,
				AssetID:     a.ID,
				Algorithm:   a.Algorithm,
				FilePath:    a.FilePath,
				QuantumRisk: a.QuantumRisk,
				Action:      a.MigrationHint,
				Frameworks:  []string{"NIST IR 8547", "CNSA 2.0", "BSI TR-02102", "EU CRA"},
				TargetYear:  year,
			})
		case RiskGroverReduced:
			counts["p3_medium"]++
			steps = append(steps, MigrationStep{
				Priority:    3,
				AssetID:     a.ID,
				Algorithm:   a.Algorithm,
				FilePath:    a.FilePath,
				QuantumRisk: a.QuantumRisk,
				Action:      a.MigrationHint,
				Frameworks:  []string{"CNSA 2.0", "BSI TR-02102"},
				TargetYear:  2030,
			})
		default:
			counts["p4_monitor"]++
			steps = append(steps, MigrationStep{
				Priority:    4,
				AssetID:     a.ID,
				Algorithm:   a.Algorithm,
				FilePath:    a.FilePath,
				QuantumRisk: a.QuantumRisk,
				Action:      a.MigrationHint,
				Frameworks:  []string{"NIST FIPS 203/204/205"},
				TargetYear:  2035,
			})
		}
	}

	sort.SliceStable(steps, func(i, j int) bool {
		if steps[i].Priority != steps[j].Priority {
			return steps[i].Priority < steps[j].Priority
		}
		if steps[i].TargetYear != steps[j].TargetYear {
			return steps[i].TargetYear < steps[j].TargetYear
		}
		return steps[i].FilePath < steps[j].FilePath
	})

	return MigrationPlan{
		Disclaimer: PlannerDisclaimer,
		Steps:      steps,
		Summary:    counts,
	}
}
