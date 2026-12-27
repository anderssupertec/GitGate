package firewall

import (
	"context"
	"errors"
	"fmt"
)

// Validate checks that the native nftables infrastructure exists
// and is owned by GitGate. It never changes firewall configuration.
func (f *NFTablesFirewall) Validate(ctx context.Context) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	if err := f.ensurePrepared(ctx); err != nil {
		return fmt.Errorf(
			"GitGate nftables infrastructure is not valid: %w",
			err,
		)
	}

	return nil
}

// Validate checks that the selected iptables backend matches the saved
// configuration and that GitGate-owned chains and anchors are prepared.
//
// IPv4 is required. IPv6 is checked when ip6tables is installed.
func (f *IPTablesFirewall) Validate(ctx context.Context) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	families := []struct {
		command  string
		required bool
	}{
		{
			command:  "iptables",
			required: true,
		},
		{
			command:  "ip6tables",
			required: false,
		},
	}

	for _, family := range families {
		if err := f.validateIPTablesFamily(
			ctx,
			family.command,
			family.required,
		); err != nil {
			return fmt.Errorf(
				"validate %s GitGate firewall infrastructure: %w",
				family.command,
				err,
			)
		}
	}

	return nil
}

func (f *IPTablesFirewall) validateIPTablesFamily(
	ctx context.Context,
	command string,
	required bool,
) error {
	if _, err := f.runner.LookPath(command); err != nil {
		if !required {
			return nil
		}

		return fmt.Errorf(
			"required firewall command %q is unavailable: %w",
			command,
			err,
		)
	}

	version, err := f.runner.Run(ctx, command, "-V")
	if err != nil {
		return fmt.Errorf("inspect backend version: %w", err)
	}

	detected, err := parseIPTablesBackend(version)
	if err != nil {
		return err
	}

	if detected != f.manager {
		return fmt.Errorf(
			"configured backend is %q, but %s uses %q",
			f.manager,
			command,
			detected,
		)
	}

	output, err := f.runner.Run(ctx, command, "-S")
	if err != nil {
		return fmt.Errorf("inspect firewall rules: %w", err)
	}

	state := inspectIPTablesPreparation(output)

	if state.chainCount != 1 {
		return fmt.Errorf(
			"GitGate chain %s is missing or ambiguous: found %d declarations",
			linuxIPTablesChain,
			state.chainCount,
		)
	}

	if state.anchorCount != 1 {
		return fmt.Errorf(
			"GitGate INPUT anchor is missing or ambiguous: found %d matching rules",
			state.anchorCount,
		)
	}

	for _, rule := range state.chainRules {
		if !isGitGateIPTablesRule(rule) {
			return fmt.Errorf(
				"GitGate chain contains a rule without a GitGate ownership marker: %s",
				rule,
			)
		}
	}

	return nil
}

// Keep this compile-time assertion close to the validation methods.
var (
	_ interface {
		Validate(context.Context) error
	} = (*NFTablesFirewall)(nil)

	_ interface {
		Validate(context.Context) error
	} = (*IPTablesFirewall)(nil)

	_ = errors.New
)
