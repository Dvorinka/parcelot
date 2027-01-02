package pqc

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	sshPubKeyRe   = regexp.MustCompile(`(?m)^(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519)\s+[A-Za-z0-9+/=]{16,}`)
	jwtCompactRe  = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	tlsCfgHintRe  = regexp.MustCompile(`(?i)(ssl_protocols|ssl_ecdh_curve|openssl\.conf|mtls|cipher_suites|tls\.minVersion|tls\.curvePreferences)\b`)
	sigstoreGPGRe = regexp.MustCompile(`(?i)(cosign|sigstore|rekor|fulcio|gpg\s+--(?:sign|verify)|pgp-signature|BEGIN PGP PUBLIC KEY BLOCK)`)
)

// extractStructuredCryptoAssets enriches CBOM scanning with SSH public keys,
// compact JWT headers, OpenSSL/nginx/Helm/Compose TLS directives, and
// Sigstore/GPG signing references. Never records secret/private payloads.
func extractStructuredCryptoAssets(rel string, raw []byte, add func(CryptoAsset)) {
	if isLikelyBinary(raw) || len(raw) > 2<<20 {
		return
	}
	text := string(raw)
	lines := strings.Split(text, "\n")

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if m := sshPubKeyRe.FindStringSubmatch(trimmed); len(m) == 2 {
			alg := m[1]
			risk := RiskQuantumVulnerableShor
			hint := "Migrate SSH keys to hardware-backed or hybrid PQC-ready SSH certificates as OpenSSH adopts ML-KEM."
			if alg == "ssh-dss" || alg == "ssh-rsa" {
				risk = RiskWeakClassical
				if alg == "ssh-rsa" {
					hint = "Replace ssh-rsa (SHA-1) with ssh-ed25519 or RSA-SHA2 and track OpenSSH hybrid PQC."
				} else {
					hint = "Remove deprecated ssh-dss (DSA) immediately."
				}
			}
			add(CryptoAsset{
				Name:          "SSH public key (" + alg + ")",
				AssetType:     "key",
				Algorithm:     alg,
				Primitive:     "signature",
				FilePath:      rel,
				LineNumber:    i + 1,
				QuantumRisk:   risk,
				MigrationHint: hint,
				Evidence:      map[string]string{"parser": "ssh-pubkey"},
			})
		}

		for _, tok := range jwtCompactRe.FindAllString(trimmed, 4) {
			parts := strings.SplitN(tok, ".", 3)
			if len(parts) < 2 {
				continue
			}
			hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil || len(hdrBytes) > 4096 {
				continue
			}
			var hdr struct {
				Alg string `json:"alg"`
			}
			if json.Unmarshal(hdrBytes, &hdr) != nil || strings.TrimSpace(hdr.Alg) == "" {
				continue
			}
			alg := strings.ToUpper(strings.TrimSpace(hdr.Alg))
			risk := RiskQuantumVulnerableShor
			hint := "Track JWT signing algorithm migration from classical asymmetric keys toward ML-DSA when standardized."
			switch {
			case alg == "NONE":
				risk = RiskWeakClassical
				hint = "Reject alg=none tokens immediately."
			case strings.HasPrefix(alg, "HS"):
				if alg == "HS256" {
					risk = RiskGroverReduced
					hint = "Ensure high-entropy >=256-bit HMAC secret (consider HS384/HS512 for larger post-quantum margin)."
				} else {
					risk = RiskQuantumSafe
					hint = "Symmetric HMAC retains strong post-quantum security margin with full-entropy keys."
				}
			case strings.HasPrefix(alg, "RS"), strings.HasPrefix(alg, "PS"), strings.HasPrefix(alg, "ES"), alg == "EDDSA":
				risk = RiskQuantumVulnerableShor
			}
			add(CryptoAsset{
				Name:          "JWT header algorithm (" + alg + ")",
				AssetType:     "algorithm",
				Algorithm:     alg,
				Primitive:     "signature",
				FilePath:      rel,
				LineNumber:    i + 1,
				QuantumRisk:   risk,
				MigrationHint: hint,
				Evidence:      map[string]string{"parser": "jwt-header"},
			})
		}

		if tlsCfgHintRe.MatchString(trimmed) && (strings.Contains(strings.ToLower(rel), "nginx") ||
			strings.Contains(strings.ToLower(rel), "helm") ||
			strings.Contains(strings.ToLower(rel), "values") ||
			strings.Contains(strings.ToLower(rel), "compose") ||
			strings.Contains(strings.ToLower(rel), "openssl") ||
			strings.Contains(trimmed, "ssl_ecdh_curve") ||
			strings.Contains(trimmed, "ssl_protocols")) {
			alg := "TLS-Config"
			risk := RiskQuantumVulnerableShor
			hint := "Configure TLS 1.3 with X25519MLKEM768 group preference and disable TLS 1.0/1.1."
			if strings.Contains(trimmed, "X25519MLKEM768") || strings.Contains(trimmed, "MLKEM") {
				alg = "X25519MLKEM768"
				risk = RiskQuantumSafe
				hint = "Hybrid TLS group configured."
			}
			add(CryptoAsset{
				Name:          "TLS/mTLS deployment directive",
				AssetType:     "protocol",
				Algorithm:     alg,
				Primitive:     "tls",
				FilePath:      rel,
				LineNumber:    i + 1,
				QuantumRisk:   risk,
				MigrationHint: hint,
				Evidence:      map[string]string{"parser": "tls-config"},
			})
		}

		if sigstoreGPGRe.MatchString(trimmed) {
			alg := "Sigstore/GPG"
			if strings.Contains(strings.ToLower(trimmed), "cosign") || strings.Contains(strings.ToLower(trimmed), "sigstore") || strings.Contains(strings.ToLower(trimmed), "rekor") {
				alg = "Sigstore-ECDSA/Fulcio"
			} else if strings.Contains(strings.ToUpper(trimmed), "PGP") || strings.Contains(strings.ToLower(trimmed), "gpg") {
				alg = "OpenPGP/GPG"
			}
			add(CryptoAsset{
				Name:          "Artifact signing reference (" + alg + ")",
				AssetType:     "algorithm",
				Algorithm:     alg,
				Primitive:     "signature",
				FilePath:      rel,
				LineNumber:    i + 1,
				QuantumRisk:   RiskQuantumVulnerableShor,
				MigrationHint: "Plan hybrid/PQC signing migration as Sigstore and OpenPGP adopt FIPS 204/205 algorithms.",
				Evidence:      map[string]string{"parser": "sigstore-gpg"},
			})
		}
	}
}
