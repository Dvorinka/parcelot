package pqc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	CBOMSchema = "parcelot.cbom.v1"

	RiskQuantumSafe           = "quantum_safe"
	RiskGroverReduced         = "grover_reduced"
	RiskQuantumVulnerableShor = "quantum_vulnerable_shor"
	RiskWeakClassical         = "weak_classical"
)

// CryptoAsset describes one discovered cryptographic algorithm, key, cert, or protocol.
type CryptoAsset struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	AssetType     string            `json:"asset_type"` // certificate | key | algorithm | protocol
	Algorithm     string            `json:"algorithm"`
	KeySizeBits   int               `json:"key_size_bits,omitempty"`
	Primitive     string            `json:"primitive"` // kem | signature | hash | cipher | tls | unknown
	FilePath      string            `json:"file_path"`
	LineNumber    int               `json:"line_number,omitempty"`
	QuantumRisk   string            `json:"quantum_risk"`
	MigrationHint string            `json:"migration_hint"`
	Evidence      map[string]string `json:"evidence,omitempty"`
}

// CBOMSummary summarizes discovered asset risk classifications.
type CBOMSummary struct {
	TotalAssets             int `json:"total_assets"`
	QuantumSafe             int `json:"quantum_safe"`
	GroverReduced           int `json:"grover_reduced"`
	QuantumVulnerableShor   int `json:"quantum_vulnerable_shor"`
	WeakClassical           int `json:"weak_classical"`
	NeedsMigrationImmediate int `json:"needs_migration_immediate"`
}

// CBOMDocument is the parcelot.cbom.v1 output document.
type CBOMDocument struct {
	Schema      string        `json:"schema"`
	GeneratedAt time.Time     `json:"generated_at"`
	Target      string        `json:"target,omitempty"`
	Summary     CBOMSummary   `json:"summary"`
	Assets      []CryptoAsset `json:"assets"`
}

type patternRule struct {
	id        string
	re        *regexp.Regexp
	name      string
	algorithm string
	primitive string
	assetType string
	risk      string
	hint      string
}

var sourceCryptoPatterns = []patternRule{
	{id: "md5", re: regexp.MustCompile(`(?i)\b(md5\.New|md5\.Sum|crypto/md5|hashlib\.md5|createHash\(['"]md5['"]\))`), name: "MD5 digest usage", algorithm: "MD5", primitive: "hash", assetType: "algorithm", risk: RiskWeakClassical, hint: "Replace MD5 with SHA-256, SHA-384, or SHA-3."},
	{id: "sha1", re: regexp.MustCompile(`(?i)\b(sha1\.New|sha1\.Sum|crypto/sha1|hashlib\.sha1|createHash\(['"]sha1['"]\))`), name: "SHA-1 digest usage", algorithm: "SHA-1", primitive: "hash", assetType: "algorithm", risk: RiskWeakClassical, hint: "Replace SHA-1 with SHA-256 or SHA-384."},
	{id: "des-rc4", re: regexp.MustCompile(`(?i)\b(crypto/des|crypto/rc4|DES-CBC|3DES|RC4)\b`), name: "Legacy symmetric cipher (DES/RC4)", algorithm: "DES/RC4", primitive: "cipher", assetType: "algorithm", risk: RiskWeakClassical, hint: "Migrate to AES-256-GCM or ChaCha20-Poly1305."},
	{id: "rsa-code", re: regexp.MustCompile(`(?i)\b(rsa\.GenerateKey|RS256|RS384|RS512|RSA-2048|RSA-4096|ssh-rsa)\b`), name: "RSA asymmetric cryptography", algorithm: "RSA", primitive: "signature", assetType: "algorithm", risk: RiskQuantumVulnerableShor, hint: "Plan transition to ML-DSA / SLH-DSA (signatures) or ML-KEM hybrid (key exchange)."},
	{id: "ecdsa-code", re: regexp.MustCompile(`(?i)\b(ecdsa\.GenerateKey|ES256|ES384|ES512|secp256r1|prime256v1|P-256|P-384)\b`), name: "ECDSA/ECDH asymmetric cryptography", algorithm: "ECDSA", primitive: "signature", assetType: "algorithm", risk: RiskQuantumVulnerableShor, hint: "Plan hybrid transition to X25519MLKEM768 (TLS) and ML-DSA (signatures)."},
	{id: "ed25519-code", re: regexp.MustCompile(`(?i)\b(ed25519\.GenerateKey|ed25519\.Sign|EdDSA|ssh-ed25519)\b`), name: "Ed25519 signature usage", algorithm: "Ed25519", primitive: "signature", assetType: "algorithm", risk: RiskQuantumVulnerableShor, hint: "Track hybrid Ed25519 + ML-DSA roadmap for long-lived trust roots."},
	{id: "x25519-code", re: regexp.MustCompile(`(?i)\b(ecdh\.X25519|curve25519|tls\.X25519)\b`), name: "X25519 key agreement", algorithm: "X25519", primitive: "kem", assetType: "algorithm", risk: RiskQuantumVulnerableShor, hint: "Prefer hybrid X25519MLKEM768 key agreement."},
	{id: "aes128", re: regexp.MustCompile(`(?i)\b(AES-128|AES128|aes-128-gcm|aes-128-cbc)\b`), name: "AES-128 symmetric cipher", algorithm: "AES-128", primitive: "cipher", assetType: "algorithm", risk: RiskGroverReduced, hint: "Upgrade to AES-256-GCM to preserve 128-bit post-quantum security margin."},
	{id: "aes256", re: regexp.MustCompile(`(?i)\b(AES-256|AES256|aes-256-gcm)\b`), name: "AES-256 symmetric cipher", algorithm: "AES-256-GCM", primitive: "cipher", assetType: "algorithm", risk: RiskQuantumSafe, hint: "Retain AES-256-GCM with proper nonce uniqueness."},
	{id: "tls-legacy", re: regexp.MustCompile(`(?i)\b(VersionTLS10|VersionTLS11|TLSv1\.0|TLSv1\.1)\b`), name: "Legacy TLS protocol (<1.2)", algorithm: "TLS-1.0/1.1", primitive: "tls", assetType: "protocol", risk: RiskWeakClassical, hint: "Enforce TLS 1.3 with X25519MLKEM768 hybrid key exchange."},
	{id: "tls13", re: regexp.MustCompile(`(?i)\b(VersionTLS13|TLSv1\.3|TLS_1_3)\b`), name: "TLS 1.3 configuration", algorithm: "TLS-1.3", primitive: "tls", assetType: "protocol", risk: RiskQuantumVulnerableShor, hint: "Enable hybrid X25519MLKEM768 curve preference on TLS 1.3."},
	{id: "mlkem", re: regexp.MustCompile(`(?i)\b(crypto/mlkem|X25519MLKEM768|ML-KEM-768|ML-KEM-1024|SecP256r1MLKEM768)\b`), name: "ML-KEM post-quantum KEM", algorithm: "ML-KEM", primitive: "kem", assetType: "algorithm", risk: RiskQuantumSafe, hint: "Maintain NIST FIPS 203 parameter sets and crypto-agility."},
	{id: "mldsa", re: regexp.MustCompile(`(?i)\b(ML-DSA|FIPS 204|SLH-DSA|FIPS 205)\b`), name: "PQC digital signature", algorithm: "ML-DSA/SLH-DSA", primitive: "signature", assetType: "algorithm", risk: RiskQuantumSafe, hint: "Maintain NIST FIPS 204/205 parameter sets."},
}

// ScanFiles inspects in-memory file contents (PEM certs/keys and source/config text)
// and emits a deterministic CBOMDocument.
func ScanFiles(target string, files map[string][]byte, now time.Time) CBOMDocument {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	assets := []CryptoAsset{}
	seen := map[string]bool{}
	add := func(a CryptoAsset) {
		key := fmt.Sprintf("%s|%s|%s|%d", a.FilePath, a.Algorithm, a.AssetType, a.LineNumber)
		if seen[key] {
			return
		}
		seen[key] = true
		a.ID = fmt.Sprintf("cbom-%04d", len(assets)+1)
		assets = append(assets, a)
	}

	for _, rel := range paths {
		raw := files[rel]
		// Inspect PEM blocks (certificates & public keys only; never emit private key bytes).
		rest := raw
		for len(rest) > 0 {
			block, next := pem.Decode(rest)
			if block == nil {
				break
			}
			rest = next
			if block.Type == "CERTIFICATE" {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					alg, bits, risk, hint := classifyPublicKey(cert.PublicKey)
					add(CryptoAsset{
						Name:          "X.509 certificate: " + cert.Subject.CommonName,
						AssetType:     "certificate",
						Algorithm:     alg,
						KeySizeBits:   bits,
						Primitive:     "signature",
						FilePath:      rel,
						QuantumRisk:   risk,
						MigrationHint: hint,
						Evidence: map[string]string{
							"signature_algorithm": cert.SignatureAlgorithm.String(),
							"not_after":           cert.NotAfter.UTC().Format(time.RFC3339),
						},
					})
				}
			} else if strings.Contains(block.Type, "PUBLIC KEY") {
				if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
					alg, bits, risk, hint := classifyPublicKey(pub)
					add(CryptoAsset{
						Name:          "PEM public key",
						AssetType:     "key",
						Algorithm:     alg,
						KeySizeBits:   bits,
						Primitive:     "signature",
						FilePath:      rel,
						QuantumRisk:   risk,
						MigrationHint: hint,
					})
				}
			}
		}

		// Structured extractors for SSH public keys, JWT headers, TLS/mTLS config, Sigstore/GPG.
		extractStructuredCryptoAssets(rel, raw, add)

		// Scan text lines for cryptographic primitives/protocol configurations.
		if !isLikelyBinary(raw) {
			lines := strings.Split(string(raw), "\n")
			for i, line := range lines {
				if strings.TrimSpace(line) == "" {
					continue
				}
				for _, rule := range sourceCryptoPatterns {
					if rule.re.MatchString(line) {
						add(CryptoAsset{
							Name:          rule.name,
							AssetType:     rule.assetType,
							Algorithm:     rule.algorithm,
							Primitive:     rule.primitive,
							FilePath:      rel,
							LineNumber:    i + 1,
							QuantumRisk:   rule.risk,
							MigrationHint: rule.hint,
							Evidence:      map[string]string{"rule_id": rule.id},
						})
					}
				}
			}
		}
	}

	var sum CBOMSummary
	sum.TotalAssets = len(assets)
	for _, a := range assets {
		switch a.QuantumRisk {
		case RiskQuantumSafe:
			sum.QuantumSafe++
		case RiskGroverReduced:
			sum.GroverReduced++
		case RiskQuantumVulnerableShor:
			sum.QuantumVulnerableShor++
		case RiskWeakClassical:
			sum.WeakClassical++
			sum.NeedsMigrationImmediate++
		}
	}

	return CBOMDocument{
		Schema:      CBOMSchema,
		GeneratedAt: now.UTC(),
		Target:      target,
		Summary:     sum,
		Assets:      assets,
	}
}

func classifyPublicKey(pub any) (alg string, bits int, risk string, hint string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits = k.N.BitLen()
		if bits < 2048 {
			return fmt.Sprintf("RSA-%d", bits), bits, RiskWeakClassical, "Replace RSA key < 2048 bits immediately; migrate to ML-DSA or hybrid TLS."
		}
		return fmt.Sprintf("RSA-%d", bits), bits, RiskQuantumVulnerableShor, "Plan migration to ML-DSA / SLH-DSA or hybrid TLS X25519MLKEM768."
	case *ecdsa.PublicKey:
		bits = k.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA-P%d", bits), bits, RiskQuantumVulnerableShor, "Plan hybrid migration to ML-DSA / X25519MLKEM768."
	case ed25519.PublicKey:
		return "Ed25519", 256, RiskQuantumVulnerableShor, "Adopt hybrid Ed25519 + ML-DSA signing for long-lived trust roots."
	default:
		return "UNKNOWN", 0, RiskWeakClassical, "Identify key algorithm and confirm post-quantum roadmap."
	}
}

func isLikelyBinary(data []byte) bool {
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

// CycloneDX16BOM is a minimal CycloneDX 1.6 CBOM representation.
type CycloneDX16BOM struct {
	BOMFormat   string               `json:"bomFormat"`
	SpecVersion string               `json:"specVersion"`
	Version     int                  `json:"version"`
	Metadata    map[string]any       `json:"metadata"`
	Components  []CycloneDXComponent `json:"components"`
}

// CycloneDXComponent represents a cryptographic-asset component in CycloneDX 1.6.
type CycloneDXComponent struct {
	Type             string              `json:"type"`
	BOMRef           string              `json:"bom-ref"`
	Name             string              `json:"name"`
	CryptoProperties map[string]any      `json:"cryptoProperties"`
	Properties       []map[string]string `json:"properties,omitempty"`
}

// ToCycloneDX16 converts a parcelot.cbom.v1 document to CycloneDX 1.6 JSON shape.
func ToCycloneDX16(doc CBOMDocument) CycloneDX16BOM {
	comps := make([]CycloneDXComponent, 0, len(doc.Assets))
	for _, a := range doc.Assets {
		cp := map[string]any{
			"assetType": a.AssetType,
			"algorithmProperties": map[string]any{
				"primitive":                a.Primitive,
				"classicalSecurityLevel":   a.KeySizeBits,
				"nistQuantumSecurityLevel": nistLevel(a.QuantumRisk),
			},
		}
		comps = append(comps, CycloneDXComponent{
			Type:             "cryptographic-asset",
			BOMRef:           a.ID,
			Name:             a.Name + " (" + a.Algorithm + ")",
			CryptoProperties: cp,
			Properties: []map[string]string{
				{"name": "parcelot:quantum_risk", "value": a.QuantumRisk},
				{"name": "parcelot:file_path", "value": a.FilePath},
				{"name": "parcelot:migration_hint", "value": a.MigrationHint},
			},
		})
	}
	return CycloneDX16BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: map[string]any{
			"timestamp": doc.GeneratedAt.UTC().Format(time.RFC3339),
			"tools":     []map[string]string{{"vendor": "Parcelot", "name": "parcelot-cbom", "version": "2.4.0"}},
		},
		Components: comps,
	}
}

func nistLevel(risk string) int {
	switch risk {
	case RiskQuantumSafe:
		return 3
	case RiskGroverReduced:
		return 1
	default:
		return 0
	}
}
