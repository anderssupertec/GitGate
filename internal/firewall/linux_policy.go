package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
)

var ErrUnsupportedLinuxPolicySnapshot = errors.New(
	"Linux policy collection is supported only on Linux",
)

// CollectLinuxPolicySnapshot collects the complete policy using the
// appropriate read-only collector for the detected firewall manager.
//
// iptables-legacy is inspected through iptables-save.
// iptables-nft and native nftables are inspected through nft JSON,
// so rules created through either frontend are included.
func CollectLinuxPolicySnapshot(
	ctx context.Context,
	manager LinuxFirewallManager,
) (PolicySnapshot, error) {
	if runtime.GOOS != "linux" {
		return PolicySnapshot{}, ErrUnsupportedLinuxPolicySnapshot
	}

	return collectLinuxPolicySnapshot(
		ctx,
		manager,
		SystemLinuxCommandRunner{},
	)
}

func collectLinuxPolicySnapshot(
	ctx context.Context,
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
) (PolicySnapshot, error) {
	if ctx == nil {
		return PolicySnapshot{}, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return PolicySnapshot{}, err
	}
	if runner == nil {
		return PolicySnapshot{}, errors.New("Linux command runner is required")
	}

	switch manager {
	case LinuxFirewallIPTables:
		return collectIPTablesPolicySnapshot(ctx, manager, runner)

	case LinuxFirewallNFTables:
		return collectNFTablesPolicySnapshot(ctx, runner)

	case LinuxFirewallIPTablesNFT:
		if err := validateIPTablesNFTFrontends(ctx, runner); err != nil {
			return PolicySnapshot{}, err
		}

		return collectNFTablesPolicySnapshot(ctx, runner)

	default:
		return PolicySnapshot{}, fmt.Errorf(
			"unsupported Linux firewall manager %q",
			manager,
		)
	}
}

// validateIPTablesNFTFrontends verifies that both address families use
// the nftables compatibility frontend before collecting the shared ruleset.
func validateIPTablesNFTFrontends(
	ctx context.Context,
	runner LinuxCommandRunner,
) error {
	families := []string{"iptables", "ip6tables"}

	for _, command := range families {
		if _, err := runner.LookPath(command); err != nil {
			return fmt.Errorf(
				"required firewall command %s is unavailable: %w",
				command,
				err,
			)
		}

		output, err := runner.Run(ctx, command, "-V")
		if err != nil {
			return fmt.Errorf(
				"inspect %s backend: %w",
				command,
				err,
			)
		}

		detected, err := parseIPTablesBackend(output)
		if err != nil {
			return fmt.Errorf(
				"inspect %s backend: %w",
				command,
				err,
			)
		}

		if detected != LinuxFirewallIPTablesNFT {
			return fmt.Errorf(
				"%s uses backend %q, expected %q",
				command,
				detected,
				LinuxFirewallIPTablesNFT,
			)
		}
	}

	return nil
}
