package firewall

import (
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func restoreTestSnapshot(
	defaultAction PolicyAction,
	rules ...PolicyRule,
) PolicySnapshot {
	return PolicySnapshot{
		Backend:    "test",
		CapturedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "input",
				Enabled:                 true,
				InboundDefault:          defaultAction,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules:                   rules,
			},
		},
	}
}

func restoreTestRule(enabled bool, port uint16) PolicyRule {
	return PolicyRule{
		ID:         "rule-1",
		Name:       "test rule",
		Direction:  PolicyDirectionInbound,
		Action:     PolicyActionAllow,
		Enabled:    enabled,
		Origin:     PolicyOriginLocal,
		CanDisable: true,
		Protocol:   domain.ProtocolTCP,
		LocalPorts: []uint16{port},
	}
}

func TestPlanGuardedPolicyRestoreRestoresUnchangedDefault(t *testing.T) {
	original := restoreTestSnapshot(PolicyActionAllow)
	applied := restoreTestSnapshot(PolicyActionBlock)
	current := restoreTestSnapshot(PolicyActionBlock)

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.RestoreDefaults) != 1 {
		t.Fatalf("RestoreDefaults count = %d, want 1", len(plan.RestoreDefaults))
	}
	if plan.RestoreDefaults[0].Original != PolicyActionAllow {
		t.Fatalf("Original = %q", plan.RestoreDefaults[0].Original)
	}
	if plan.RestoreDefaults[0].ExpectedCurrent != PolicyActionBlock {
		t.Fatalf("ExpectedCurrent = %q", plan.RestoreDefaults[0].ExpectedCurrent)
	}
	if len(plan.Conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %+v", plan.Conflicts)
	}
}

func TestPlanGuardedPolicyRestoreDoesNotOverwriteChangedDefault(t *testing.T) {
	original := restoreTestSnapshot(PolicyActionAllow)
	applied := restoreTestSnapshot(PolicyActionBlock)
	current := restoreTestSnapshot(PolicyActionAllow)

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.RestoreDefaults) != 0 {
		t.Fatalf("RestoreDefaults count = %d, want 0", len(plan.RestoreDefaults))
	}
	if len(plan.Conflicts) != 1 {
		t.Fatalf("Conflicts count = %d, want 1", len(plan.Conflicts))
	}
}

func TestPlanGuardedPolicyRestoreRestoresUnchangedRule(t *testing.T) {
	originalRule := restoreTestRule(true, 443)
	appliedRule := restoreTestRule(false, 443)

	original := restoreTestSnapshot(PolicyActionAllow, originalRule)
	applied := restoreTestSnapshot(PolicyActionBlock, appliedRule)
	current := restoreTestSnapshot(PolicyActionBlock, appliedRule)

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.RestoreRules) != 1 {
		t.Fatalf("RestoreRules count = %d, want 1", len(plan.RestoreRules))
	}
	if !plan.RestoreRules[0].Original.Enabled {
		t.Fatal("original rule enabled state was not preserved")
	}
	if plan.RestoreRules[0].ExpectedCurrent.Enabled {
		t.Fatal("expected applied rule state was not preserved")
	}
}

func TestPlanGuardedPolicyRestoreSkipsRuleChangedByAdministrator(t *testing.T) {
	originalRule := restoreTestRule(true, 443)
	appliedRule := restoreTestRule(false, 443)
	changedRule := restoreTestRule(true, 8443)

	original := restoreTestSnapshot(PolicyActionAllow, originalRule)
	applied := restoreTestSnapshot(PolicyActionBlock, appliedRule)
	current := restoreTestSnapshot(PolicyActionBlock, changedRule)

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.RestoreRules) != 0 {
		t.Fatalf("RestoreRules count = %d, want 0", len(plan.RestoreRules))
	}
	if len(plan.Conflicts) != 1 {
		t.Fatalf("Conflicts count = %d, want 1", len(plan.Conflicts))
	}
}

func TestPlanGuardedPolicyRestoreDoesNotRecreateDeletedRule(t *testing.T) {
	originalRule := restoreTestRule(true, 443)

	original := restoreTestSnapshot(PolicyActionAllow, originalRule)
	applied := restoreTestSnapshot(PolicyActionBlock)
	current := restoreTestSnapshot(PolicyActionBlock)

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.RestoreRules) != 0 {
		t.Fatalf("RestoreRules count = %d, want 0", len(plan.RestoreRules))
	}
	if len(plan.Conflicts) != 1 {
		t.Fatalf("Conflicts count = %d, want 1", len(plan.Conflicts))
	}
}

func TestPlanGuardedPolicyRestoreRejectsDifferentBackends(t *testing.T) {
	original := restoreTestSnapshot(PolicyActionAllow)
	applied := restoreTestSnapshot(PolicyActionBlock)
	current := restoreTestSnapshot(PolicyActionBlock)
	current.Backend = "other"

	if _, err := PlanGuardedPolicyRestore(original, applied, current); err == nil {
		t.Fatal("expected backend mismatch error")
	}
}

func TestPlanGuardedPolicyRestoreRejectsIncompleteSnapshot(t *testing.T) {
	original := restoreTestSnapshot(PolicyActionAllow)
	applied := restoreTestSnapshot(PolicyActionBlock)
	current := restoreTestSnapshot(PolicyActionBlock)
	current.Complete = false

	if _, err := PlanGuardedPolicyRestore(original, applied, current); err == nil {
		t.Fatal("expected incomplete snapshot error")
	}
}

func TestPlanGuardedPolicyRestoreReportsMissingProfile(t *testing.T) {
	original := restoreTestSnapshot(PolicyActionAllow)
	applied := restoreTestSnapshot(PolicyActionBlock)

	current := PolicySnapshot{
		Backend:    "test",
		CapturedAt: time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "different-input",
				Enabled:                 true,
				InboundDefault:          PolicyActionBlock,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
			},
		},
	}

	plan, err := PlanGuardedPolicyRestore(original, applied, current)
	if err != nil {
		t.Fatalf("PlanGuardedPolicyRestore() error = %v", err)
	}

	if len(plan.Conflicts) != 1 {
		t.Fatalf("Conflicts count = %d, want 1", len(plan.Conflicts))
	}
	if plan.Conflicts[0].ProfileName != "input" {
		t.Fatalf("Conflict profile = %q, want input", plan.Conflicts[0].ProfileName)
	}
}
