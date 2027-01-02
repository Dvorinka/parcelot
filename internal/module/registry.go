package module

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

const RegistryIndexSchema = "parcelot.registry.index.v1"

// OpenSPDXAllowlist lists licenses permitted for community packs and registry entries.
var OpenSPDXAllowlist = map[string]bool{
	"MIT":          true,
	"Apache-2.0":   true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"MPL-2.0":      true,
	"CC0-1.0":      true,
	"CC-BY-4.0":    true,
}

// RegistryEntry describes one signed module, rule pack, or open-license intel pack.
type RegistryEntry struct {
	ID            string `json:"id"`
	Version       string `json:"version"`
	Kind          string `json:"kind"` // module | rule-pack | intel-pack
	License       string `json:"license"`
	Compatibility string `json:"compatibility"`
	SHA256        string `json:"sha256"`
	DownloadURL   string `json:"download_url,omitempty"`
	Description   string `json:"description"`
}

// RegistryIndex is an Ed25519-signed catalog of Parcelot modules and community packs.
type RegistryIndex struct {
	Schema      string          `json:"schema"`
	GeneratedAt time.Time       `json:"generated_at"`
	Entries     []RegistryEntry `json:"entries"`
	Signature   string          `json:"signature"`
}

func canonicalRegistryBytes(idx RegistryIndex) ([]byte, error) {
	unsigned := idx
	unsigned.Signature = ""
	return json.Marshal(unsigned)
}

// SignRegistryIndex signs idx with Ed25519 after verifying every entry's license.
func SignRegistryIndex(idx RegistryIndex, priv ed25519.PrivateKey) (RegistryIndex, error) {
	if idx.Schema == "" {
		idx.Schema = RegistryIndexSchema
	}
	for _, e := range idx.Entries {
		if !OpenSPDXAllowlist[strings.TrimSpace(e.License)] {
			return RegistryIndex{}, fmt.Errorf("entry %s license %q is not in the open-license allowlist", e.ID, e.License)
		}
		if e.Kind != "module" && e.Kind != "rule-pack" && e.Kind != "intel-pack" {
			return RegistryIndex{}, fmt.Errorf("entry %s has unsupported kind %q", e.ID, e.Kind)
		}
	}
	payload, err := canonicalRegistryBytes(idx)
	if err != nil {
		return RegistryIndex{}, err
	}
	idx.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
	return idx, nil
}

// VerifyRegistryIndex validates the schema, Ed25519 signature, and license allowlist.
func VerifyRegistryIndex(idx RegistryIndex, pub ed25519.PublicKey) error {
	if idx.Schema != RegistryIndexSchema {
		return fmt.Errorf("unsupported registry schema %q", idx.Schema)
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key length")
	}
	sig, err := base64.StdEncoding.DecodeString(idx.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid registry signature encoding")
	}
	payload, err := canonicalRegistryBytes(idx)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("registry index signature verification failed")
	}
	for _, e := range idx.Entries {
		if !OpenSPDXAllowlist[strings.TrimSpace(e.License)] {
			return fmt.Errorf("entry %s license %q rejected by open-license policy", e.ID, e.License)
		}
	}
	return nil
}

// VerifyEntryDigest checks a downloaded/local archive against the signed SHA-256 hex digest.
func VerifyEntryDigest(data []byte, wantHex string) error {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, strings.TrimSpace(wantHex)) {
		return fmt.Errorf("digest mismatch: got %s, want %s", got, wantHex)
	}
	return nil
}
