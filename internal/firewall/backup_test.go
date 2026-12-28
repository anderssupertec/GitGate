package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testPolicyBackup(t *testing.T) PolicyBackup {
	t.Helper()

	capturedAt := time.Date(
		2026, time.December, 28,
		12, 0, 0, 0,
		time.UTC,
	)

	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: capturedAt,
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "inet/filter/input",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
			},
		},
	}

	plan, err := PlanSecurePolicy(snapshot, nil)
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	backup, err := SealPolicyBackup(PolicyBackup{
		CreatedAt: time.Date(
			2026, time.December, 28,
			12, 5, 0, 0,
			time.UTC,
		),
		Platform:      "linux",
		Backend:       "nftables",
		Snapshot:      snapshot,
		Plan:          plan,
		OriginalState: json.RawMessage(`{"ruleset":"original"}`),
	})
	if err != nil {
		t.Fatalf("SealPolicyBackup() error = %v", err)
	}

	return backup
}

func TestSealPolicyBackup(t *testing.T) {
	backup := testPolicyBackup(t)

	if backup.Version != PolicyBackupVersion {
		t.Fatalf(
			"Version = %d, want %d",
			backup.Version,
			PolicyBackupVersion,
		)
	}
	if backup.Checksum == "" {
		t.Fatal("checksum is empty")
	}
	if err := backup.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestSealPolicyBackupRejectsInvalidOriginalState(t *testing.T) {
	backup := testPolicyBackup(t)
	backup.OriginalState = json.RawMessage(`not-json`)

	if _, err := SealPolicyBackup(backup); err == nil {
		t.Fatal("expected invalid original state error")
	}
}

func TestSealPolicyBackupRejectsInconsistentPlan(t *testing.T) {
	backup := testPolicyBackup(t)
	backup.Plan.Backend = "iptables"

	if _, err := SealPolicyBackup(backup); err == nil {
		t.Fatal("expected inconsistent plan error")
	}
}

func TestPolicyBackupDetectsTampering(t *testing.T) {
	backup := testPolicyBackup(t)
	backup.OriginalState = json.RawMessage(`{"ruleset":"modified"}`)

	if err := backup.Validate(); err == nil {
		t.Fatal("expected integrity validation error")
	}
}

func TestPolicyBackupDetectsPlanModification(t *testing.T) {
	backup := testPolicyBackup(t)
	backup.Plan.SetInboundDefaultBlockFor = []string{"another-profile"}

	if err := backup.Validate(); err == nil {
		t.Fatal("expected plan validation error")
	}
}

func TestWriteAndReadPolicyBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall", "backup.json")
	backup := testPolicyBackup(t)

	if err := WritePolicyBackup(path, backup); err != nil {
		t.Fatalf("WritePolicyBackup() error = %v", err)
	}

	loaded, err := ReadPolicyBackup(path)
	if err != nil {
		t.Fatalf("ReadPolicyBackup() error = %v", err)
	}

	if loaded.Checksum != backup.Checksum {
		t.Fatal("loaded checksum does not match original")
	}
	if err := loaded.Validate(); err != nil {
		t.Fatalf("loaded backup validation error = %v", err)
	}
}

func TestWritePolicyBackupDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.json")
	backup := testPolicyBackup(t)

	if err := WritePolicyBackup(path, backup); err != nil {
		t.Fatalf("first WritePolicyBackup() error = %v", err)
	}

	if err := WritePolicyBackup(path, backup); err == nil {
		t.Fatal("expected existing backup error")
	}

	loaded, err := ReadPolicyBackup(path)
	if err != nil {
		t.Fatalf("ReadPolicyBackup() error = %v", err)
	}
	if loaded.Checksum != backup.Checksum {
		t.Fatal("existing backup was changed")
	}
}

func TestReadPolicyBackupRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.json")
	backup := testPolicyBackup(t)

	if err := WritePolicyBackup(path, backup); err != nil {
		t.Fatalf("WritePolicyBackup() error = %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	data[len(data)-2] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := ReadPolicyBackup(path); err == nil {
		t.Fatal("expected corrupted backup error")
	}
}

func TestReadPolicyBackupRejectsUnsupportedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.json")

	if err := os.WriteFile(
		path,
		[]byte(`{"version":999}`),
		0600,
	); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := ReadPolicyBackup(path); err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestWritePolicyBackupRejectsInvalidBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.json")

	if err := WritePolicyBackup(path, PolicyBackup{}); err == nil {
		t.Fatal("expected invalid backup error")
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup file should not exist, stat error = %v", err)
	}
}
