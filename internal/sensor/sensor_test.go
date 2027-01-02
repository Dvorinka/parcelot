package sensor

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeObservationsAndSpoolRoundTrip(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	obs := []Observation{
		{Kind: "arp", IP: "10.0.0.1", MAC: "aa:bb:cc:dd:ee:ff", ObservedAt: now},
		{Kind: "arp", IP: "10.0.0.25", MAC: "11:11:11:11:11:11", ObservedAt: now},
		{Kind: "arp", IP: "10.0.0.25", MAC: "22:22:22:22:22:22", ObservedAt: now},
		{Kind: "dhcp", ServerMAC: "99:99:99:99:99:99", ObservedAt: now},
		{Kind: "dns", Resolver: "198.51.100.53", Domain: "api.internal", Answer: "10.0.0.5", ObservedAt: now},
		{Kind: "dns", Resolver: "10.0.0.2", Domain: "api.internal", Answer: "198.51.100.99", ObservedAt: now},
		{Kind: "ipv6_ra", ServerMAC: "de:ad:be:ef:00:01", ObservedAt: now},
	}
	alerts := AnalyzeObservations(obs, Config{
		GatewayIP: "10.0.0.1", GatewayMAC: "00:11:22:33:44:55",
		TrustedDHCPMACs:   []string{"00:11:22:33:44:55"},
		TrustedResolvers:  []string{"10.0.0.2"},
		TrustedIPv6Router: "00:11:22:33:44:55",
	})
	if len(alerts) != 6 {
		t.Fatalf("expected 6 passive alerts covering all scenarios, got %d: %+v", len(alerts), alerts)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	env, err := SealAlerts(alerts, secret, priv)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenAlerts(env, secret, pub)
	if err != nil || len(opened) != len(alerts) {
		t.Fatalf("OpenAlerts failed: len=%d err=%v", len(opened), err)
	}
	// Tampering with ciphertext must fail signature/GCM verification.
	env.Ciphertext = "AAAA" + env.Ciphertext[4:]
	if _, err := OpenAlerts(env, secret, pub); err == nil {
		t.Fatal("expected tampered spool envelope to fail")
	}
}

func TestHostOSParsers(t *testing.T) {
	deb := ParseDpkgStatus([]byte("Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3\n\nPackage: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n"))
	if len(deb) != 1 || deb[0].Name != "openssl" {
		t.Fatalf("unexpected deb inventory: %+v", deb)
	}
	apk := ParseApkInstalled([]byte("P: busybox\nV: 1.36.1-r15\nA: x86_64\n\nP: musl\nV: 1.2.4-r2\nA: x86_64\n"))
	if len(apk) != 2 || apk[1].Name != "musl" {
		t.Fatalf("unexpected apk inventory: %+v", apk)
	}
}

// TestSensorIsStrictlyPassive ensures neither internal/sensor nor cmd/parcelot-sensor
// references raw-socket transmit/packet-injection syscalls.
func TestSensorIsStrictlyPassive(t *testing.T) {
	forbidden := []string{"syscall.Sendto", "syscall.Sendmsg", "syscall.SOCK_RAW", "gopacket/pcap", "AF_PACKET", "WritePacketData"}
	dirs := []string{".", filepath.Join("..", "..", "cmd", "parcelot-sensor")}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			for _, bad := range forbidden {
				if strings.Contains(src, bad) {
					t.Fatalf("forbidden packet-injection token %q found in %s/%s", bad, dir, e.Name())
				}
			}
		}
	}
}
