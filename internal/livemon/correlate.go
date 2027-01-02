package livemon

import "fmt"

// CorrelationInput joins verified exposed assets with reachable KEV findings
// and recent drift/sensor observations.
type CorrelationInput struct {
	AssetID      string
	AssetValue   string
	ProjectID    string
	KEVVulnIDs   []string
	DriftCount   int
	SensorAlerts int
	Owner        string
}

// ExposedAlert is one ranked correlation alert explaining why an asset is exposed now.
type ExposedAlert struct {
	Severity           string         `json:"severity"`
	Title              string         `json:"title"`
	Confidence         string         `json:"confidence"`
	CorrelationChain   map[string]any `json:"correlation_chain"`
	ExpectedChangeNote string         `json:"expected_change_note"`
}

// CorrelateExposedNow produces ranked alerts only when real verified exposure
// signals exist (KEV + asset, or drift/sensor anomalies).
func CorrelateExposedNow(in CorrelationInput) *ExposedAlert {
	hasKEV := len(in.KEVVulnIDs) > 0
	if !hasKEV && in.DriftCount == 0 && in.SensorAlerts == 0 {
		return nil
	}
	sev := "MEDIUM"
	conf := "medium"
	title := fmt.Sprintf("Exposed asset %s observed posture drift", in.AssetValue)
	note := "Verify whether recent DNS/TLS/network observations match a planned maintenance change."
	switch {
	case hasKEV && (in.DriftCount > 0 || in.SensorAlerts > 0):
		sev, conf = "CRITICAL", "high"
		title = fmt.Sprintf("Exposed asset %s carries KEV advisory with active drift/sensor alert", in.AssetValue)
	case hasKEV:
		sev, conf = "HIGH", "high"
		title = fmt.Sprintf("Verified exposed asset %s linked to KEV advisory (%s)", in.AssetValue, in.KEVVulnIDs[0])
	case in.SensorAlerts > 0:
		sev, conf = "HIGH", "medium"
		title = fmt.Sprintf("Passive sensor alert on asset %s (%d events)", in.AssetValue, in.SensorAlerts)
	}
	return &ExposedAlert{
		Severity:   sev,
		Title:      title,
		Confidence: conf,
		CorrelationChain: map[string]any{
			"asset_id":      in.AssetID,
			"asset_value":   in.AssetValue,
			"project_id":    in.ProjectID,
			"kev_vuln_ids":  in.KEVVulnIDs,
			"drift_count":   in.DriftCount,
			"sensor_alerts": in.SensorAlerts,
			"owner":         in.Owner,
		},
		ExpectedChangeNote: note,
	}
}
