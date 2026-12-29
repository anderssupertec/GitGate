//go:build windows

package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// DisableWindowsFirewallConflictsResumable continues a previously backed-up
// firewall operation without replacing the original backup.
func DisableWindowsFirewallConflictsResumable(
	ctx context.Context,
	conflicts []WindowsFirewallConflict,
	backupPath string,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	return disableWindowsFirewallConflictsResumable(
		ctx,
		conflicts,
		backupPath,
		windowsFirewallInstallationPowerShellRunner{},
	)
}

func disableWindowsFirewallConflictsResumable(
	ctx context.Context,
	conflicts []WindowsFirewallConflict,
	backupPath string,
	runner windowsFirewallInstallationRunner,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if runner == nil {
		return errors.New("Windows Firewall installation runner is required")
	}
	if strings.TrimSpace(backupPath) == "" {
		return errors.New("Windows Firewall conflict backup path is required")
	}

	_, names, err := validateWindowsFirewallConflictSelection(conflicts)
	if err != nil {
		return err
	}

	_, err = os.Stat(backupPath)
	if errors.Is(err, os.ErrNotExist) {
		return disableWindowsFirewallConflicts(
			ctx,
			conflicts,
			backupPath,
			runner,
		)
	}
	if err != nil {
		return fmt.Errorf("inspect existing Windows Firewall backup: %w", err)
	}

	backup, err := ReadWindowsFirewallConflictBackup(backupPath)
	if err != nil {
		return fmt.Errorf("validate existing Windows Firewall backup: %w", err)
	}

	if err := validateWindowsFirewallResumeSelection(conflicts, backup.Rules); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := runner.Disable(ctx, names); err != nil {
		restoreErr := runner.Restore(ctx, rulesFromConflicts(conflicts))
		if restoreErr != nil {
			return fmt.Errorf(
				"disable conflicting Windows Firewall rules: %w; rollback also failed: %v; original backup retained at %s",
				err,
				restoreErr,
				backupPath,
			)
		}

		return fmt.Errorf(
			"disable conflicting Windows Firewall rules: %w; selected rules were restored; original backup retained at %s",
			err,
			backupPath,
		)
	}

	return nil
}

func validateWindowsFirewallResumeSelection(
	conflicts []WindowsFirewallConflict,
	backedUpRules []WindowsFirewallConflictRule,
) error {
	backupByName := make(map[string]WindowsFirewallConflictRule, len(backedUpRules))
	for _, rule := range backedUpRules {
		backupByName[strings.ToLower(strings.TrimSpace(rule.Name))] = rule
	}

	for _, conflict := range conflicts {
		name := strings.TrimSpace(conflict.Name)
		backedUp, exists := backupByName[strings.ToLower(name)]
		if !exists {
			return fmt.Errorf(
				"Windows Firewall rule %q is not covered by the existing backup; refusing to disable it",
				name,
			)
		}

		if !strings.EqualFold(
			strings.TrimSpace(conflict.DisplayName),
			strings.TrimSpace(backedUp.DisplayName),
		) {
			return fmt.Errorf(
				"Windows Firewall rule %q has a different display name than its backup",
				name,
			)
		}

		if !sameWindowsFirewallProfiles(conflict.Profiles, backedUp.Profiles) {
			return fmt.Errorf(
				"Windows Firewall rule %q has different profiles than its backup",
				name,
			)
		}
	}

	return nil
}

func sameWindowsFirewallProfiles(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	profiles := make(map[string]int, len(a))
	for _, profile := range a {
		profiles[strings.ToLower(strings.TrimSpace(profile))]++
	}

	for _, profile := range b {
		key := strings.ToLower(strings.TrimSpace(profile))
		if profiles[key] == 0 {
			return false
		}
		profiles[key]--
	}

	return true
}

func rulesFromConflicts(
	conflicts []WindowsFirewallConflict,
) []WindowsFirewallConflictRule {
	rules := make([]WindowsFirewallConflictRule, 0, len(conflicts))
	for _, conflict := range conflicts {
		rules = append(rules, WindowsFirewallConflictRule{
			Name:        conflict.Name,
			DisplayName: conflict.DisplayName,
			Profiles:    append([]string(nil), conflict.Profiles...),
		})
	}
	return rules
}
