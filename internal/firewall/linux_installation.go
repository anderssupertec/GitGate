package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
)

var ErrUnsupportedLinuxFirewallInstallation = errors.New(
	"Linux firewall installation is supported only on Linux",
)

// PrepareDetectedLinuxFirewall detects the active Linux packet-filtering
// backend, prepares GitGate-owned firewall infrastructure and validates it.
//
// It never flushes the firewall ruleset or modifies unrelated firewall
// objects. The returned manager must be persisted in the local configuration.
func PrepareDetectedLinuxFirewall(
	ctx context.Context,
) (LinuxFirewallManager, error) {
	if runtime.GOOS != "linux" {
		return "", ErrUnsupportedLinuxFirewallInstallation
	}

	return prepareDetectedLinuxFirewall(
		ctx,
		SystemLinuxCommandRunner{},
	)
}

func prepareDetectedLinuxFirewall(
	ctx context.Context,
	runner LinuxCommandRunner,
) (LinuxFirewallManager, error) {
	if ctx == nil {
		return "", errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	if runner == nil {
		return "", errors.New("Linux command runner is required")
	}

	detection, err := detectLinuxFirewall(ctx, runner)
	if err != nil {
		return "", fmt.Errorf("detect Linux firewall backend: %w", err)
	}

	if err := detection.Validate(); err != nil {
		return "", fmt.Errorf("validate Linux firewall detection: %w", err)
	}

	if len(detection.Active) != 1 {
		return "", fmt.Errorf(
			"expected exactly one active Linux firewall backend, found %d",
			len(detection.Active),
		)
	}

	manager := detection.Active[0]

	switch manager {
	case LinuxFirewallNFTables:
		if err := prepareNFTablesFirewall(ctx, runner); err != nil {
			return "", fmt.Errorf(
				"prepare native nftables infrastructure: %w",
				err,
			)
		}

		if err := validateNFTablesPreparation(ctx, runner); err != nil {
			return "", fmt.Errorf(
				"validate native nftables infrastructure: %w",
				err,
			)
		}

	case LinuxFirewallIPTables, LinuxFirewallIPTablesNFT:
		if err := prepareIPTablesFirewall(
			ctx,
			manager,
			runner,
		); err != nil {
			return "", fmt.Errorf(
				"prepare %s infrastructure: %w",
				manager,
				err,
			)
		}

		backend, err := newIPTablesFirewall(manager, runner)
		if err != nil {
			return "", fmt.Errorf(
				"initialize %s validation: %w",
				manager,
				err,
			)
		}

		if err := backend.Validate(ctx); err != nil {
			return "", fmt.Errorf(
				"validate %s infrastructure: %w",
				manager,
				err,
			)
		}

	default:
		return "", fmt.Errorf(
			"unsupported detected Linux firewall backend %q",
			manager,
		)
	}

	return manager, nil
}
