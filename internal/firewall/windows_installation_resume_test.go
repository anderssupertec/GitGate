//go:build windows

package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisableWindowsFirewallConflictsResumableReusesExistingBackup(t *testing.T) {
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

	err = disableWindowsFirewallConflictsResumable(
		context.Background(),
		testWindowsFirewallConflicts(),
		path,
		runner,
	)
	if err != nil {
		t.Fatalf("resume failed: %v", err)
	}

	if len(runner.disabledNames) != 1 ||
		runner.disabledNames[0] != "ExampleRule" {
		t.Fatalf("disabled names = %v", runner.disabledNames)
	}

	if len(runner.restoredRules) != 0 {
		t.Fatalf("unexpected rollback: %v", runner.restoredRules)
	}

	if _, err := ReadWindowsFirewallConflictBackup(path); err != nil {
		t.Fatalf("original backup was not preserved: %v", err)
	}
}

func TestDisableWindowsFirewallConflictsResumableRejectsUnbackedRule(t *testing.T) {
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

	conflicts := []WindowsFirewallConflict{
		{
			Name:        "DifferentRule",
			DisplayName: "Different inbound rule",
			Profiles:    []string{"Public"},
		},
	}

	runner := &mockWindowsFirewallInstallationRunner{}

	err = disableWindowsFirewallConflictsResumable(
		context.Background(),
		conflicts,
		path,
		runner,
	)
	if err == nil || !strings.Contains(err.Error(), "not covered by the existing backup") {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(runner.disabledNames) != 0 {
		t.Fatalf("unbacked rules were disabled: %v", runner.disabledNames)
	}
}

func TestDisableWindowsFirewallConflictsResumableRejectsChangedRule(t *testing.T) {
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

	conflicts := testWindowsFirewallConflicts()
	conflicts[0].DisplayName = "Changed display name"

	runner := &mockWindowsFirewallInstallationRunner{}

	err = disableWindowsFirewallConflictsResumable(
		context.Background(),
		conflicts,
		path,
		runner,
	)
	if err == nil || !strings.Contains(err.Error(), "different display name") {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(runner.disabledNames) != 0 {
		t.Fatalf("changed rule was disabled: %v", runner.disabledNames)
	}
}

func TestDisableWindowsFirewallConflictsResumableRollsBackOnFailure(t *testing.T) {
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

	expectedErr := errors.New("simulated disable failure")
	runner := &mockWindowsFirewallInstallationRunner{
		disableErr: expectedErr,
	}

	err = disableWindowsFirewallConflictsResumable(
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
		t.Fatalf("original backup was not retained: %v", err)
	}
}

func TestSameWindowsFirewallProfilesIgnoresOrderAndCase(t *testing.T) {
	if !sameWindowsFirewallProfiles(
		[]string{"Private", "Public"},
		[]string{"public", "private"},
	) {
		t.Fatal("expected profile sets to match")
	}

	if sameWindowsFirewallProfiles(
		[]string{"Private", "Public"},
		[]string{"Public", "Domain"},
	) {
		t.Fatal("expected different profile sets")
	}
}
