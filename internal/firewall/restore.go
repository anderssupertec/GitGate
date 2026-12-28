package firewall

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
)

// PolicyDefaultRestore describes a guarded restoration of an inbound
// default action. Restoration is allowed only while the current value
// still equals the value applied by GitGate.
type PolicyDefaultRestore struct {
	ProfileName     string
	ExpectedCurrent PolicyAction
	Original        PolicyAction
}

// PolicyRuleRestore describes a guarded restoration of a rule that
// existed both before and after GitGate applied Secure Mode.
type PolicyRuleRestore struct {
	ProfileName     string
	RuleID          string
	ExpectedCurrent PolicyRule
	Original        PolicyRule
}

// PolicyRestoreConflict describes a change that must not be overwritten.
type PolicyRestoreConflict struct {
	ProfileName string
	RuleID      string
	Reason      string
}

// GuardedPolicyRestorePlan contains only changes that can be safely
// reversed without overwriting modifications made after Secure Mode
// was applied.
type GuardedPolicyRestorePlan struct {
	Backend         string
	RestoreDefaults []PolicyDefaultRestore
	RestoreRules    []PolicyRuleRestore
	Conflicts       []PolicyRestoreConflict
}

// PlanGuardedPolicyRestore compares the original, post-application and
// current firewall snapshots.
//
// A setting is restored only when its current value still exactly matches
// the value recorded immediately after GitGate applied Secure Mode.
//
// Rules deleted during Secure Mode are deliberately not recreated:
// their absence cannot distinguish GitGate's deletion from a later
// administrator deletion.
func PlanGuardedPolicyRestore(
	original PolicySnapshot,
	applied PolicySnapshot,
	current PolicySnapshot,
) (GuardedPolicyRestorePlan, error) {
	if err := original.Validate(); err != nil {
		return GuardedPolicyRestorePlan{}, fmt.Errorf(
			"validate original firewall snapshot: %w", err,
		)
	}
	if err := applied.Validate(); err != nil {
		return GuardedPolicyRestorePlan{}, fmt.Errorf(
			"validate applied firewall snapshot: %w", err,
		)
	}
	if err := current.Validate(); err != nil {
		return GuardedPolicyRestorePlan{}, fmt.Errorf(
			"validate current firewall snapshot: %w", err,
		)
	}

	if original.Backend != applied.Backend ||
		original.Backend != current.Backend {
		return GuardedPolicyRestorePlan{}, errors.New(
			"firewall snapshots use different backends",
		)
	}

	originalProfiles := indexPolicyProfiles(original)
	appliedProfiles := indexPolicyProfiles(applied)
	currentProfiles := indexPolicyProfiles(current)

	plan := GuardedPolicyRestorePlan{
		Backend: original.Backend,
	}

	for profileName, originalProfile := range originalProfiles {
		appliedProfile, exists := appliedProfiles[profileName]
		if !exists {
			return GuardedPolicyRestorePlan{}, fmt.Errorf(
				"applied snapshot is missing profile %q",
				profileName,
			)
		}

		currentProfile, exists := currentProfiles[profileName]
		if !exists {
			plan.Conflicts = append(
				plan.Conflicts,
				PolicyRestoreConflict{
					ProfileName: profileName,
					Reason:      "profile is missing from current firewall policy",
				},
			)
			continue
		}

		if originalProfile.InboundDefault != appliedProfile.InboundDefault {
			switch {
			case currentProfile.InboundDefault == appliedProfile.InboundDefault:
				plan.RestoreDefaults = append(
					plan.RestoreDefaults,
					PolicyDefaultRestore{
						ProfileName:     profileName,
						ExpectedCurrent: appliedProfile.InboundDefault,
						Original:        originalProfile.InboundDefault,
					},
				)

			default:
				plan.Conflicts = append(
					plan.Conflicts,
					PolicyRestoreConflict{
						ProfileName: profileName,
						Reason:      "inbound default changed after GitGate applied Secure Mode",
					},
				)
			}
		}

		originalRules := indexPolicyRules(originalProfile)
		appliedRules := indexPolicyRules(appliedProfile)
		currentRules := indexPolicyRules(currentProfile)

		for ruleID, originalRule := range originalRules {
			appliedRule, exists := appliedRules[ruleID]
			if !exists {
				// The rule was removed during Secure Mode. Recreating it
				// could override an administrator's subsequent deletion.
				plan.Conflicts = append(
					plan.Conflicts,
					PolicyRestoreConflict{
						ProfileName: profileName,
						RuleID:      ruleID,
						Reason:      "rule was removed by Secure Mode; automatic recreation is unsafe",
					},
				)
				continue
			}

			if reflect.DeepEqual(originalRule, appliedRule) {
				continue
			}

			currentRule, exists := currentRules[ruleID]
			if !exists {
				plan.Conflicts = append(
					plan.Conflicts,
					PolicyRestoreConflict{
						ProfileName: profileName,
						RuleID:      ruleID,
						Reason:      "rule is missing from current firewall policy",
					},
				)
				continue
			}

			if !reflect.DeepEqual(currentRule, appliedRule) {
				plan.Conflicts = append(
					plan.Conflicts,
					PolicyRestoreConflict{
						ProfileName: profileName,
						RuleID:      ruleID,
						Reason:      "rule changed after GitGate applied Secure Mode",
					},
				)
				continue
			}

			plan.RestoreRules = append(
				plan.RestoreRules,
				PolicyRuleRestore{
					ProfileName:     profileName,
					RuleID:          ruleID,
					ExpectedCurrent: appliedRule,
					Original:        originalRule,
				},
			)
		}
	}

	sort.Slice(plan.RestoreDefaults, func(i, j int) bool {
		return plan.RestoreDefaults[i].ProfileName <
			plan.RestoreDefaults[j].ProfileName
	})

	sort.Slice(plan.RestoreRules, func(i, j int) bool {
		if plan.RestoreRules[i].ProfileName != plan.RestoreRules[j].ProfileName {
			return plan.RestoreRules[i].ProfileName <
				plan.RestoreRules[j].ProfileName
		}
		return plan.RestoreRules[i].RuleID <
			plan.RestoreRules[j].RuleID
	})

	sort.Slice(plan.Conflicts, func(i, j int) bool {
		if plan.Conflicts[i].ProfileName != plan.Conflicts[j].ProfileName {
			return plan.Conflicts[i].ProfileName <
				plan.Conflicts[j].ProfileName
		}
		return plan.Conflicts[i].RuleID <
			plan.Conflicts[j].RuleID
	})

	return plan, nil
}

func indexPolicyProfiles(
	snapshot PolicySnapshot,
) map[string]PolicyProfile {
	result := make(map[string]PolicyProfile, len(snapshot.Profiles))
	for _, profile := range snapshot.Profiles {
		result[profile.Name] = profile
	}
	return result
}

func indexPolicyRules(
	profile PolicyProfile,
) map[string]PolicyRule {
	result := make(map[string]PolicyRule, len(profile.Rules))
	for _, rule := range profile.Rules {
		result[rule.ID] = rule
	}
	return result
}
