-- +goose Up
ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence',
        'module'
    ));

-- +goose Down
ALTER TABLE scan_requests DROP CONSTRAINT IF EXISTS scan_requests_scan_type_check;
ALTER TABLE scan_requests ADD CONSTRAINT scan_requests_scan_type_check
    CHECK (scan_type IN (
        'dependency-vulnerabilities','container-vulnerabilities','filesystem-vulnerabilities',
        'sbom-analysis','license-risks','secret-detection','misconfiguration-detection',
        'repository-security-posture','package-supply-chain-risks','malicious-package-intelligence'
    ));
