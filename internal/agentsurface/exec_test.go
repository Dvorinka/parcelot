package agentsurface

import (
	"testing"

	"github.com/dvorinka/parcelot/internal/settings"
)

func TestPreviewRedactsRegistrySecrets(t *testing.T) {
	for _, entry := range settings.Entries() {
		if !entry.Secret {
			continue
		}
		values := map[string]any{entry.Key: "private-fixture"}
		preview := RedactPreviewValue(values).(map[string]any)
		if preview[entry.Key] != "[redacted]" || values[entry.Key] != "private-fixture" {
			t.Errorf("preview did not safely redact %s", entry.Key)
		}
	}
}
