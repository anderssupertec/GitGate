package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"time"
)

const linuxPolicyOriginalStateVersion = 1

// LinuxPolicyOriginalState stores the native firewall configuration captured
// before GitGate applies Secure Mode changes.
//
// For nftables-based backends NFTablesJSON contains the complete native
// nftables ruleset.
//
// For iptables-legacy IPTablesIPv4 and IPTablesIPv6 contain complete
// iptables-save dumps, including tables other than filter.
type LinuxPolicyOriginalState struct {
	Version      int    `json:"version"`
	Manager      string `json:"manager"`
	NFTablesJSON string `json:"nftables_json,omitempty"`
	IPTablesIPv4 string `json:"iptables_ipv4,omitempty"`
	IPTablesIPv6 string `json:"iptables_ipv6,omitempty"`
}

// CaptureLinuxPolicyBackup captures the current Linux firewall policy,
// calculates the Secure Mode plan and creates a sealed backup.
//
// This function does not modify the firewall.
func CaptureLinuxPolicyBackup(
	ctx context.Context,
	manager LinuxFirewallManager,
	permanentPorts []PermanentPort,
) (PolicyBackup, error) {
	if runtime.GOOS != "linux" {
		return PolicyBackup{}, ErrUnsupportedLinuxPolicySnapshot
	}

	return captureLinuxPolicyBackup(
		ctx,
		manager,
		permanentPorts,
		SystemLinuxCommandRunner{},
	)
}

func captureLinuxPolicyBackup(
	ctx context.Context,
	manager LinuxFirewallManager,
	permanentPorts []PermanentPort,
	runner LinuxCommandRunner,
) (PolicyBackup, error) {
	if ctx == nil {
		return PolicyBackup{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return PolicyBackup{}, err
	}
	if runner == nil {
		return PolicyBackup{}, errors.New("Linux command runner is required")
	}

	var (
		snapshot     PolicySnapshot
		original     LinuxPolicyOriginalState
		capturedAt   time.Time
		captureError error
	)

	switch manager {
	case LinuxFirewallNFTables, LinuxFirewallIPTablesNFT:
		snapshot, original, capturedAt, captureError =
			captureNFTablesBackupState(ctx, manager, runner)

	case LinuxFirewallIPTables:
		snapshot, original, capturedAt, captureError =
			captureIPTablesLegacyBackupState(ctx, runner)

	default:
		return PolicyBackup{}, fmt.Errorf(
			"unsupported Linux firewall manager %q",
			manager,
		)
	}

	if captureError != nil {
		return PolicyBackup{}, captureError
	}
	if err := ctx.Err(); err != nil {
		return PolicyBackup{}, err
	}

	if err := snapshot.Validate(); err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"validate captured Linux firewall policy: %w",
			err,
		)
	}

	plan, err := PlanSecurePolicy(snapshot, permanentPorts)
	if err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"plan Linux Secure Mode policy: %w",
			err,
		)
	}

	original.Version = linuxPolicyOriginalStateVersion
	original.Manager = string(manager)

	originalJSON, err := json.Marshal(original)
	if err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"encode original Linux firewall state: %w",
			err,
		)
	}

	backup := PolicyBackup{
		Version:       PolicyBackupVersion,
		CreatedAt:     capturedAt,
		Platform:      "linux",
		Backend:       snapshot.Backend,
		Snapshot:      snapshot,
		Plan:          plan,
		OriginalState: originalJSON,
	}

	sealed, err := SealPolicyBackup(backup)
	if err != nil {
		return PolicyBackup{}, fmt.Errorf(
			"seal Linux firewall backup: %w",
			err,
		)
	}

	return sealed, nil
}

func captureNFTablesBackupState(
	ctx context.Context,
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
) (
	PolicySnapshot,
	LinuxPolicyOriginalState,
	time.Time,
	error,
) {
	if manager != LinuxFirewallNFTables &&
		manager != LinuxFirewallIPTablesNFT {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("unsupported nftables backup manager %q", manager)
	}

	if manager == LinuxFirewallIPTablesNFT {
		if err := validateIPTablesNFTFrontends(ctx, runner); err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf("validate iptables-nft frontends: %w", err)
		}
	}

	if _, err := runner.LookPath("nft"); err != nil {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("required firewall command nft is unavailable: %w", err)
	}

	output, err := runner.Run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("capture nftables ruleset: %w", err)
	}

	if !json.Valid([]byte(output)) {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			errors.New("nft returned invalid JSON ruleset")
	}

	capturedAt := time.Now().UTC()

	snapshot, err := parseNFTablesPolicySnapshot(output, capturedAt)
	if err != nil {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("parse captured nftables policy: %w", err)
	}

	if err := snapshot.Validate(); err != nil {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("captured nftables policy is not complete: %w", err)
	}

	original := LinuxPolicyOriginalState{
		Version:      linuxPolicyOriginalStateVersion,
		Manager:      string(manager),
		NFTablesJSON: output,
	}

	return snapshot, original, capturedAt, nil
}

func captureIPTablesLegacyBackupState(
	ctx context.Context,
	runner LinuxCommandRunner,
) (
	PolicySnapshot,
	LinuxPolicyOriginalState,
	time.Time,
	error,
) {
	type familyCommands struct {
		command     string
		saveCommand string
		name        string
	}

	families := []familyCommands{
		{
			command:     "iptables",
			saveCommand: "iptables-save",
			name:        "ipv4",
		},
		{
			command:     "ip6tables",
			saveCommand: "ip6tables-save",
			name:        "ipv6",
		},
	}

	original := LinuxPolicyOriginalState{
		Version: linuxPolicyOriginalStateVersion,
		Manager: string(LinuxFirewallIPTables),
	}

	var profiles []PolicyProfile

	for _, family := range families {
		if err := ctx.Err(); err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{}, err
		}

		if _, err := runner.LookPath(family.command); err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"required firewall command %s is unavailable: %w",
					family.command,
					err,
				)
		}

		if _, err := runner.LookPath(family.saveCommand); err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"required firewall command %s is unavailable: %w",
					family.saveCommand,
					err,
				)
		}

		version, err := runner.Run(ctx, family.command, "-V")
		if err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf("inspect %s backend: %w", family.command, err)
		}

		detected, err := parseIPTablesBackend(version)
		if err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf("inspect %s backend: %w", family.command, err)
		}

		if detected != LinuxFirewallIPTables {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"%s uses backend %q, expected %q",
					family.command,
					detected,
					LinuxFirewallIPTables,
				)
		}

		// Preserve the complete native ruleset, not only the filter table.
		fullState, err := runner.Run(
			ctx,
			family.saveCommand,
			"-c",
		)
		if err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"capture complete %s firewall ruleset: %w",
					family.saveCommand,
					err,
				)
		}

		// The policy planner currently analyzes the filter table.
		filterState, err := runner.Run(
			ctx,
			family.saveCommand,
			"-c",
			"-t",
			"filter",
		)
		if err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"capture %s filter policy: %w",
					family.saveCommand,
					err,
				)
		}

		profile, complete, err := parseIPTablesPolicyProfile(
			filterState,
			family.name,
		)
		if err != nil {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"parse %s filter policy: %w",
					family.saveCommand,
					err,
				)
		}
		if !complete {
			return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
				fmt.Errorf(
					"%w: %s filter policy contains unsupported or incomplete rules",
					ErrIncompletePolicySnapshot,
					family.name,
				)
		}

		profiles = append(profiles, profile)

		switch family.name {
		case "ipv4":
			original.IPTablesIPv4 = fullState
		case "ipv6":
			original.IPTablesIPv6 = fullState
		}
	}

	capturedAt := time.Now().UTC()

	snapshot := PolicySnapshot{
		Backend:    string(LinuxFirewallIPTables),
		CapturedAt: capturedAt,
		Complete:   len(profiles) == len(families),
		Profiles:   profiles,
	}

	if err := snapshot.Validate(); err != nil {
		return PolicySnapshot{}, LinuxPolicyOriginalState{}, time.Time{},
			fmt.Errorf("validate captured iptables policy: %w", err)
	}

	return snapshot, original, capturedAt, nil
}
