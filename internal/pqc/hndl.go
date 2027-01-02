package pqc

// HNDLDisclaimer states clearly that CRQC timelines are scenario inputs, not predictions.
const HNDLDisclaimer = "CRQC arrival date unknown - scenario-based planning"

// HNDLInput captures Mosca's theorem parameters in years:
// X = data confidentiality shelf-life, Y = migration duration, Z = CRQC horizon scenario.
type HNDLInput struct {
	DataShelfLifeYears float64 `json:"data_shelf_life_years"`
	MigrationYears     float64 `json:"migration_years"`
	CRQCHorizonYears   float64 `json:"crqc_horizon_years"`
}

// HNDLScenario is one evaluated horizon entry.
type HNDLScenario struct {
	Name             string  `json:"name"`
	CRQCHorizonYears float64 `json:"crqc_horizon_years"`
	RequiredYears    float64 `json:"required_years"`
	MarginYears      float64 `json:"margin_years"`
	AtRisk           bool    `json:"at_risk"`
	Urgency          string  `json:"urgency"` // immediate | elevated | monitor
}

// HNDLResult reports the Mosca HNDL assessment across primary input and standard horizons.
type HNDLResult struct {
	Input      HNDLInput      `json:"input"`
	Disclaimer string         `json:"disclaimer"`
	Primary    HNDLScenario   `json:"primary"`
	Scenarios  []HNDLScenario `json:"scenarios"`
}

func evalMosca(name string, x, y, z float64) HNDLScenario {
	req := x + y
	margin := z - req
	atRisk := req > z
	urgency := "monitor"
	if margin <= 0 {
		urgency = "immediate"
	} else if margin <= 3 {
		urgency = "elevated"
	}
	return HNDLScenario{
		Name:             name,
		CRQCHorizonYears: z,
		RequiredYears:    req,
		MarginYears:      margin,
		AtRisk:           atRisk,
		Urgency:          urgency,
	}
}

// EvaluateHNDL computes Mosca's theorem (X + Y > Z) against the requested horizon
// plus reference 5-year, 10-year, and 15-year planning scenarios.
func EvaluateHNDL(in HNDLInput) HNDLResult {
	if in.DataShelfLifeYears < 0 {
		in.DataShelfLifeYears = 0
	}
	if in.MigrationYears < 0 {
		in.MigrationYears = 0
	}
	if in.CRQCHorizonYears <= 0 {
		in.CRQCHorizonYears = 10
	}
	return HNDLResult{
		Input:      in,
		Disclaimer: HNDLDisclaimer,
		Primary:    evalMosca("selected", in.DataShelfLifeYears, in.MigrationYears, in.CRQCHorizonYears),
		Scenarios: []HNDLScenario{
			evalMosca("5-year planning scenario", in.DataShelfLifeYears, in.MigrationYears, 5),
			evalMosca("10-year planning scenario", in.DataShelfLifeYears, in.MigrationYears, 10),
			evalMosca("15-year planning scenario", in.DataShelfLifeYears, in.MigrationYears, 15),
		},
	}
}
