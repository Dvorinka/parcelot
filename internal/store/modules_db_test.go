//go:build dbtest

package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/dvorinka/parcelot/internal/module"
)

func TestInstalledModulesRoundTripTenantIsolationAndRemoveDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, userA := newDBTestOrgAndUser(t, st, ctx)
	orgB, _ := newDBTestOrgAndUser(t, st, ctx)
	manifest := module.Manifest{
		Schema: module.ManifestSchema, ID: "example-fixture-scanner", Version: "1.0.0", Type: module.TypeScanner,
		Entrypoint: "bin/example", Inputs: []string{module.InputFilesystem},
		Capabilities:   module.Capabilities{ReadScope: []string{"input"}},
		ResourceLimits: module.ResourceLimits{MaxMemoryMiB: 256, MaxPIDs: 64, MaxCPUMillicores: 1000, MaxDiskMiB: 64, TimeoutSeconds: 300},
		Outputs:        module.Outputs{Schema: module.OutputSchema, Kind: "findings"},
		License:        "MIT", Signature: "c2lnbmF0dXJl",
	}
	installed, err := st.InstallModule(ctx, InstalledModule{
		OrgID: orgA, ModuleID: manifest.ID, Version: manifest.Version, Type: manifest.Type,
		Manifest: manifest, ManifestSHA256: strings.Repeat("a", 64), ArchiveSHA256: strings.Repeat("b", 64),
		ArchiveStorage: "control-plane", ArchiveKey: "orgs/" + orgA.String() + "/modules/x.tar.gz",
		ArchiveSizeBytes: 128, Signature: manifest.Signature, SigningKey: strings.Repeat("c", 64),
		License: manifest.License, InstalledBy: &userA,
	})
	if err != nil {
		t.Fatalf("InstallModule: %v", err)
	}
	if installed.ID.String() == "00000000-0000-0000-0000-000000000000" || installed.Manifest.ID != manifest.ID {
		t.Fatalf("installed = %+v", installed)
	}
	if _, err := st.InstallModule(ctx, InstalledModule{
		OrgID: orgA, ModuleID: manifest.ID, Version: manifest.Version, Type: manifest.Type,
		Manifest: manifest, ManifestSHA256: installed.ManifestSHA256, ArchiveSHA256: installed.ArchiveSHA256,
		ArchiveStorage: "control-plane", ArchiveKey: installed.ArchiveKey, ArchiveSizeBytes: 128,
		Signature: manifest.Signature, SigningKey: installed.SigningKey, License: manifest.License,
	}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate install error = %v, want ErrExists", err)
	}
	rows, err := st.ListModules(ctx, orgA, 10)
	if err != nil || len(rows) != 1 || rows[0].ID != installed.ID {
		t.Fatalf("ListModules = %+v err=%v", rows, err)
	}
	if rows, err := st.ListModules(ctx, orgB, 10); err != nil || len(rows) != 0 {
		t.Fatalf("org B modules = %+v err=%v", rows, err)
	}
	if _, err := st.ModuleByID(ctx, orgB, installed.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("org B ModuleByID error = %v, want ErrNotFound", err)
	}
	if err := st.RemoveModule(ctx, orgB, installed.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("org B RemoveModule error = %v, want ErrNotFound", err)
	}
	if err := st.RemoveModule(ctx, orgA, installed.ID); err != nil {
		t.Fatalf("RemoveModule: %v", err)
	}
	if rows, err := st.ListModules(ctx, orgA, 10); err != nil || len(rows) != 0 {
		t.Fatalf("modules after remove = %+v err=%v", rows, err)
	}
}
