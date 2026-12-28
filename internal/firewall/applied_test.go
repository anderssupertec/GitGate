package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testAppliedSnapshot(t *testing.T, backup PolicyBackup) PolicySnapshot {
	t.Helper()

	applied := cloneAppliedTestSnapshot(backup.Snapshot)
	applied.CapturedAt = backup.Snapshot.CapturedAt.Add(time.Minute)

	for i := range applied.Profiles {
		if appliedTestContainsString(
			backup.Plan.SetInboundDefaultBlockFor,
			applied.Profiles[i].Name,
		) {
			applied.Profiles[i].InboundDefault = PolicyActionBlock
		}

		for j := range applied.Profiles[i].Rules {
			ref := PolicyRuleRef{
				ProfileName: applied.Profiles[i].Name,
				RuleID:      applied.Profiles[i].Rules[j].ID,
			}
			for _, planned := range backup.Plan.DisableRules {
				if planned == ref {
					applied.Profiles[i].Rules[j].Enabled = false
				}
			}
		}
	}

	return applied
}

func cloneAppliedTestSnapshot(snapshot PolicySnapshot) PolicySnapshot {
	cloned := snapshot
	cloned.Profiles = make([]PolicyProfile, len(snapshot.Profiles))

	for i, profile := range snapshot.Profiles {
		cloned.Profiles[i] = profile
		cloned.Profiles[i].Rules = make([]PolicyRule, len(profile.Rules))

		for j, rule := range profile.Rules {
			cloned.Profiles[i].Rules[j] = rule
			cloned.Profiles[i].Rules[j].LocalPorts = append(
				[]uint16(nil),
				rule.LocalPorts...,
			)
		}
	}

	return cloned
}

func appliedTestContainsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func TestSealPolicyAppliedState(t *testing.T) {
	backup := testPolicyBackup(t)
	applied := testAppliedSnapshot(t, backup)

	state, err := SealPolicyAppliedState(backup, applied)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	if state.Version != PolicyAppliedStateVersion {
		t.Fatalf(
			"Version = %d, want %d",
			state.Version,
			PolicyAppliedStateVersion,
		)
	}
	if state.BackupChecksum != backup.Checksum {
		t.Fatal("applied state is not linked to the original backup")
	}
	if err := state.Validate(backup); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestSealPolicyAppliedStateRejectsWrongBackend(t *testing.T) {
	backup := testPolicyBackup(t)
	applied := testAppliedSnapshot(t, backup)
	applied.Backend = "iptables"

	if _, err := SealPolicyAppliedState(backup, applied); err == nil {
		t.Fatal("expected backend mismatch error")
	}
}

func TestSealPolicyAppliedStateRejectsUnappliedDefault(t *testing.T) {
	backup := testPolicyBackup(t)
	applied := testAppliedSnapshot(t, backup)
	applied.Profiles[0].InboundDefault = PolicyActionAllow

	if _, err := SealPolicyAppliedState(backup, applied); err == nil {
		t.Fatal("expected unapplied default error")
	}
}

func TestSealPolicyAppliedStateRejectsEnabledPlannedRule(t *testing.T) {
	backup := testPolicyBackup(t)
	backup.Snapshot.Profiles[0].Rules = []PolicyRule{
		{
			ID:         "allow-443",
			Name:       "allow HTTPS",
			Direction:  PolicyDirectionInbound,
			Action:     PolicyActionAllow,
			Enabled:    true,
			Origin:     PolicyOriginLocal,
			CanDisable: true,
			Protocol:   "tcp",
			LocalPorts: []uint16{443},
		},
	}

	plan, err := PlanSecurePolicy(backup.Snapshot, nil)
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}
	backup.Plan = plan

	backup, err = SealPolicyBackup(backup)
	if err != nil {
		t.Fatalf("SealPolicyBackup() error = %v", err)
	}

	applied := testAppliedSnapshot(t, backup)
	applied.Profiles[0].Rules[0].Enabled = true

	if _, err := SealPolicyAppliedState(backup, applied); err == nil {
		t.Fatal("expected enabled planned rule error")
	}
}

func TestPolicyAppliedStateDetectsTampering(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	state.Snapshot.Profiles[0].InboundDefault = PolicyActionAllow
	if err := state.Validate(backup); err == nil {
		t.Fatal("expected integrity validation error")
	}
}

func TestPolicyAppliedStateRejectsDifferentBackup(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	otherBackup := backup
	otherBackup.CreatedAt = otherBackup.CreatedAt.Add(time.Minute)
	otherBackup, err = SealPolicyBackup(otherBackup)
	if err != nil {
		t.Fatalf("SealPolicyBackup() error = %v", err)
	}

	if err := state.Validate(otherBackup); err == nil {
		t.Fatal("expected backup mismatch error")
	}
}

func TestWriteAndReadPolicyAppliedState(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "firewall", "applied.json")
	if err := WritePolicyAppliedState(path, backup, state); err != nil {
		t.Fatalf("WritePolicyAppliedState() error = %v", err)
	}

	loaded, err := ReadPolicyAppliedState(path, backup)
	if err != nil {
		t.Fatalf("ReadPolicyAppliedState() error = %v", err)
	}
	if loaded.Checksum != state.Checksum {
		t.Fatal("loaded checksum does not match original")
	}
}

func TestWritePolicyAppliedStateDoesNotOverwrite(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "applied.json")
	if err := WritePolicyAppliedState(path, backup, state); err != nil {
		t.Fatalf("first WritePolicyAppliedState() error = %v", err)
	}
	if err := WritePolicyAppliedState(path, backup, state); err == nil {
		t.Fatal("expected existing state error")
	}

	loaded, err := ReadPolicyAppliedState(path, backup)
	if err != nil {
		t.Fatalf("ReadPolicyAppliedState() error = %v", err)
	}
	if loaded.Checksum != state.Checksum {
		t.Fatal("existing applied state was changed")
	}
}

func TestReadPolicyAppliedStateRejectsCorruption(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "applied.json")
	if err := WritePolicyAppliedState(path, backup, state); err != nil {
		t.Fatalf("WritePolicyAppliedState() error = %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	data[len(data)-2] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := ReadPolicyAppliedState(path, backup); err == nil {
		t.Fatal("expected corrupted state error")
	}
}

func TestPolicyAppliedStateJSONRoundTrip(t *testing.T) {
	backup := testPolicyBackup(t)
	state, err := SealPolicyAppliedState(
		backup,
		testAppliedSnapshot(t, backup),
	)
	if err != nil {
		t.Fatalf("SealPolicyAppliedState() error = %v", err)
	}

	data, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	var decoded PolicyAppliedState
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if err := decoded.Validate(backup); err != nil {
		t.Fatalf("decoded Validate() error = %v", err)
	}
}
