//go:build windows

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockWindowsFirewallInstallationRunner struct {
	auditOutput []byte
	auditErr    error
	disableErr  error
	restoreErr  error

	disabledNames []string
	restoredRules []WindowsFirewallConflictRule

	backupPath string
}

func (m *mockWindowsFirewallInstallationRunner) Audit(
	_ context.Context,
) ([]byte, error) {
	return m.auditOutput, m.auditErr
}

func (m *mockWindowsFirewallInstallationRunner) Disable(
	_ context.Context,
	names []string,
) error {
	m.disabledNames = append([]string(nil), names...)
	return m.disableErr
}

func (m *mockWindowsFirewallInstallationRunner) Restore(
	_ context.Context,
	rules []WindowsFirewallConflictRule,
) error {
	m.restoredRules = append([]WindowsFirewallConflictRule(nil), rules...)
	return m.restoreErr
}

func testWindowsFirewallConflicts() []WindowsFirewallConflict {
	return []WindowsFirewallConflict{
		{
			Name:        "ExampleRule",
			DisplayName: "Example inbound rule",
			Profiles:    []string{"Private", "Public"},
		},
	}
}

func TestAuditWindowsFirewallConflicts(t *testing.T) {
	runner := &mockWindowsFirewallInstallationRunner{
		auditOutput: []byte(`[
			{
				"name": "ExampleRule",
				"display_name": "Example inbound rule",
				"profiles": ["Private", "Public"]
			}
		]`),
	}

	conflicts, err := auditWindowsFirewallConflicts(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf("auditWindowsFirewallConflicts() error = %v", err)
	}

	if len(conflicts) != 1 {
		t.Fatalf("conflicts = %d, want 1", len(conflicts))
	}

	if conflicts[0].Name != "ExampleRule" {
		t.Errorf("rule name = %q", conflicts[0].Name)
	}

	if len(conflicts[0].Profiles) != 2 {
		t.Errorf("profiles = %v", conflicts[0].Profiles)
	}
}

func TestAuditWindowsFirewallConflictsRejectsInvalidJSON(t *testing.T) {
	runner := &mockWindowsFirewallInstallationRunner{
		auditOutput: []byte("not-json"),
	}

	_, err := auditWindowsFirewallConflicts(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected JSON decoding error")
	}
}

func TestAuditWindowsFirewallConflictsRejectsIncompleteRule(t *testing.T) {
	tests := []struct {
		name   string
		output string
	}{
		{
			name:   "empty name",
			output: `[{"name":"","display_name":"Example","profiles":["Public"]}]`,
		},
		{
			name:   "empty display name",
			output: `[{"name":"Example","display_name":"","profiles":["Public"]}]`,
		},
		{
			name:   "missing profiles",
			output: `[{"name":"Example","display_name":"Example"}]`,
		},
		{
			name:   "empty profile",
			output: `[{"name":"Example","display_name":"Example","profiles":[""]}]`,
		},
		{
			name: "duplicate identity",
			output: `[
				{"name":"Example","display_name":"One","profiles":["Public"]},
				{"name":"example","display_name":"Two","profiles":["Private"]}
			]`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := &mockWindowsFirewallInstallationRunner{
				auditOutput: []byte(test.output),
			}

			_, err := auditWindowsFirewallConflicts(
				context.Background(),
				runner,
			)
			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestValidateWindowsFirewallConflictSelection(t *testing.T) {
	rules, names, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatalf("validateWindowsFirewallConflictSelection() error = %v", err)
	}

	if len(rules) != 1 || len(names) != 1 {
		t.Fatalf("rules = %d, names = %d", len(rules), len(names))
	}

	if names[0] != "ExampleRule" {
		t.Errorf("name = %q", names[0])
	}
}

func TestValidateWindowsFirewallConflictSelectionRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name      string
		conflicts []WindowsFirewallConflict
	}{
		{
			name: "empty selection",
		},
		{
			name: "empty rule name",
			conflicts: []WindowsFirewallConflict{
				{
					DisplayName: "Example",
					Profiles:    []string{"Public"},
				},
			},
		},
		{
			name: "empty display name",
			conflicts: []WindowsFirewallConflict{
				{
					Name:     "Example",
					Profiles: []string{"Public"},
				},
			},
		},
		{
			name: "missing profiles",
			conflicts: []WindowsFirewallConflict{
				{
					Name:        "Example",
					DisplayName: "Example",
				},
			},
		},
		{
			name: "duplicate names",
			conflicts: []WindowsFirewallConflict{
				{
					Name:        "Example",
					DisplayName: "One",
					Profiles:    []string{"Public"},
				},
				{
					Name:        "example",
					DisplayName: "Two",
					Profiles:    []string{"Private"},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := validateWindowsFirewallConflictSelection(
				test.conflicts,
			)
			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestWindowsFirewallConflictBackupSealAndValidate(t *testing.T) {
	rules, _, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		t.Fatalf("sealWindowsFirewallConflictBackup() error = %v", err)
	}

	if err := validateWindowsFirewallConflictBackup(backup); err != nil {
		t.Fatalf("validateWindowsFirewallConflictBackup() error = %v", err)
	}

	backup.Rules[0].DisplayName = "Modified rule"

	if err := validateWindowsFirewallConflictBackup(backup); err == nil {
		t.Fatal("expected checksum validation error after modification")
	}
}

func TestWindowsFirewallConflictBackupRejectsUnsupportedVersion(t *testing.T) {
	backup := WindowsFirewallConflictBackup{
		Version: 999,
	}

	if err := validateWindowsFirewallConflictBackup(backup); err == nil {
		t.Fatal("expected unsupported version error")
	}
}

func TestWriteAndReadWindowsFirewallConflictBackup(t *testing.T) {
	rules, _, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")

	if err := writeWindowsFirewallConflictBackup(path, backup); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	loaded, err := ReadWindowsFirewallConflictBackup(path)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}

	if len(loaded.Rules) != 1 {
		t.Fatalf("loaded rules = %d, want 1", len(loaded.Rules))
	}

	if loaded.Rules[0].Name != "ExampleRule" {
		t.Errorf("loaded rule name = %q", loaded.Rules[0].Name)
	}
}

func TestWriteWindowsFirewallConflictBackupRefusesOverwrite(t *testing.T) {
	rules, _, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")

	if err := writeWindowsFirewallConflictBackup(path, backup); err != nil {
		t.Fatal(err)
	}

	err = writeWindowsFirewallConflictBackup(path, backup)
	if err == nil {
		t.Fatal("expected refusal to overwrite existing backup")
	}
}

func TestReadWindowsFirewallConflictBackupRejectsTampering(t *testing.T) {
	rules, _, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		t.Fatal(err)
	}

	backup.Rules[0].Name = "ChangedRule"

	data, err := json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "tampered.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	_, err = ReadWindowsFirewallConflictBackup(path)
	if err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("ReadWindowsFirewallConflictBackup() error = %v", err)
	}
}

func TestDisableWindowsFirewallConflictsSavesBackupBeforeDisabling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")

	runner := &mockWindowsFirewallInstallationRunner{}
	err := disableWindowsFirewallConflicts(
		context.Background(),
		testWindowsFirewallConflicts(),
		path,
		runner,
	)
	if err != nil {
		t.Fatalf("disableWindowsFirewallConflicts() error = %v", err)
	}

	if len(runner.disabledNames) != 1 ||
		runner.disabledNames[0] != "ExampleRule" {
		t.Fatalf("disabled names = %v", runner.disabledNames)
	}

	backup, err := ReadWindowsFirewallConflictBackup(path)
	if err != nil {
		t.Fatalf("backup was not written before disabling: %v", err)
	}

	if len(backup.Rules) != 1 {
		t.Fatalf("backup rules = %d", len(backup.Rules))
	}

	if len(runner.restoredRules) != 0 {
		t.Fatalf("unexpected rollback: %v", runner.restoredRules)
	}
}

func TestDisableWindowsFirewallConflictsRollsBackOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")
	expectedErr := errors.New("simulated firewall failure")

	runner := &mockWindowsFirewallInstallationRunner{
		disableErr: expectedErr,
	}

	err := disableWindowsFirewallConflicts(
		context.Background(),
		testWindowsFirewallConflicts(),
		path,
		runner,
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf("error = %v, want %v", err, expectedErr)
	}

	if len(runner.restoredRules) != 1 {
		t.Fatalf("rollback rules = %d, want 1", len(runner.restoredRules))
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("backup should be retained after failed operation: %v", err)
	}
}

func TestDisableWindowsFirewallConflictsRetainsBackupWhenRollbackFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")

	runner := &mockWindowsFirewallInstallationRunner{
		disableErr: errors.New("disable failed"),
		restoreErr: errors.New("restore failed"),
	}

	err := disableWindowsFirewallConflicts(
		context.Background(),
		testWindowsFirewallConflicts(),
		path,
		runner,
	)

	if err == nil {
		t.Fatal("expected combined disable and rollback error")
	}

	if !strings.Contains(err.Error(), "rollback also failed") {
		t.Fatalf("error does not report rollback failure: %v", err)
	}

	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("backup should be retained: %v", statErr)
	}
}

func TestDisableWindowsFirewallConflictsDoesNotOverwriteExistingBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")

	rules, _, err := validateWindowsFirewallConflictSelection(
		testWindowsFirewallConflicts(),
	)
	if err != nil {
		t.Fatal(err)
	}

	backup, err := sealWindowsFirewallConflictBackup(rules)
	if err != nil {
		t.Fatal(err)
	}

	if err := writeWindowsFirewallConflictBackup(path, backup); err != nil {
		t.Fatal(err)
	}

	runner := &mockWindowsFirewallInstallationRunner{}

	err = disableWindowsFirewallConflicts(
		context.Background(),
		testWindowsFirewallConflicts(),
		path,
		runner,
	)
	if err == nil {
		t.Fatal("expected refusal to overwrite existing backup")
	}

	if len(runner.disabledNames) != 0 {
		t.Fatalf("rules were disabled despite existing backup: %v", runner.disabledNames)
	}
}

func TestDisableWindowsFirewallConflictsRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	path := filepath.Join(t.TempDir(), "firewall-conflicts.json")
	runner := &mockWindowsFirewallInstallationRunner{}

	err := disableWindowsFirewallConflicts(
		ctx,
		testWindowsFirewallConflicts(),
		path,
		runner,
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}

	if len(runner.disabledNames) != 0 {
		t.Fatalf("unexpected disabled rules: %v", runner.disabledNames)
	}
}
