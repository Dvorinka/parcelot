package sensor

import (
	"bufio"
	"bytes"
	"strings"
)

// HostPackage represents one read-only Linux OS package entry reported by the optional sensor (P30-07).
type HostPackage struct {
	Ecosystem string `json:"ecosystem"` // deb | apk
	Name      string `json:"name"`
	Version   string `json:"version"`
	Arch      string `json:"arch,omitempty"`
}

// ParseDpkgStatus reads Debian/Ubuntu /var/lib/dpkg/status content without executing package managers.
func ParseDpkgStatus(data []byte) []HostPackage {
	out := []HostPackage{}
	var name, version, arch, status string
	flush := func() {
		if name != "" && version != "" && (status == "" || strings.Contains(status, "installed")) {
			out = append(out, HostPackage{Ecosystem: "deb", Name: name, Version: version, Arch: arch})
		}
		name, version, arch, status = "", "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package: "):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		case strings.HasPrefix(line, "Version: "):
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		case strings.HasPrefix(line, "Architecture: "):
			arch = strings.TrimSpace(strings.TrimPrefix(line, "Architecture: "))
		case strings.HasPrefix(line, "Status: "):
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
		}
	}
	flush()
	return out
}

// ParseApkInstalled reads Alpine /lib/apk/db/installed content without executing apk.
func ParseApkInstalled(data []byte) []HostPackage {
	out := []HostPackage{}
	var name, version, arch string
	flush := func() {
		if name != "" && version != "" {
			out = append(out, HostPackage{Ecosystem: "apk", Name: name, Version: version, Arch: arch})
		}
		name, version, arch = "", "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		case strings.HasPrefix(line, "V:"):
			version = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		case strings.HasPrefix(line, "A:"):
			arch = strings.TrimSpace(strings.TrimPrefix(line, "A:"))
		}
	}
	flush()
	return out
}
