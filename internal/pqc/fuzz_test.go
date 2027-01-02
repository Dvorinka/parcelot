package pqc

import (
	"testing"
	"time"
)

func FuzzParseCryptoArtifacts(f *testing.F) {
	seeds := []string{
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyKeyData user@host",
		"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.sig",
		"ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;",
		"-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----",
		"cosign sign --key cosign.key ghcr.io/example/app:v1",
		"",
		"\x00\x01\x02\x03",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data string) {
		doc := ScanFiles("fuzz", map[string][]byte{"nginx-openssl-values.txt": []byte(data)}, now)
		_ = EvaluateComplianceProfiles(doc)
		_ = ToCycloneDX16(doc)
	})
}
