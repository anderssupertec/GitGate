package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
)

var ErrUnsupportedIPTablesPreparation = errors.New(
	"iptables firewall preparation is supported only on Linux",
)

func PrepareIPTablesFirewall(
	ctx context.Context,
	manager LinuxFirewallManager,
) error {
	if runtime.GOOS != "linux" {
		return ErrUnsupportedIPTablesPreparation
	}

	return prepareIPTablesFirewall(
		ctx,
		manager,
		SystemLinuxCommandRunner{},
	)
}

func prepareIPTablesFirewall(
	ctx context.Context,
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if runner == nil {
		return errors.New("Linux command runner is required")
	}

	if manager != LinuxFirewallIPTables &&
		manager != LinuxFirewallIPTablesNFT {
		return fmt.Errorf(
			"unsupported iptables firewall manager %q",
			manager,
		)
	}

	if err := prepareIPTablesFamily(
		ctx,
		manager,
		runner,
		"iptables",
		true,
	); err != nil {
		return fmt.Errorf("prepare IPv4 firewall: %w", err)
	}

	if err := prepareIPTablesFamily(
		ctx,
		manager,
		runner,
		"ip6tables",
		false,
	); err != nil {
		return fmt.Errorf("prepare IPv6 firewall: %w", err)
	}

	return nil
}

func prepareIPTablesFamily(
	ctx context.Context,
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
	command string,
	required bool,
) error {
	if _, err := runner.LookPath(command); err != nil {
		if !required {
			return nil
		}

		return fmt.Errorf(
			"required firewall command %q is unavailable: %w",
			command,
			err,
		)
	}

	version, err := runner.Run(ctx, command, "-V")
	if err != nil {
		return fmt.Errorf(
			"inspect %s backend: %w",
			command,
			err,
		)
	}

	detected, err := parseIPTablesBackend(version)
	if err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}

	if detected != manager {
		return fmt.Errorf(
			"%s uses backend %q, but GitGate selected %q",
			command,
			detected,
			manager,
		)
	}

	output, err := runner.Run(ctx, command, "-S")
	if err != nil {
		return fmt.Errorf(
			"inspect %s filter rules: %w",
			command,
			err,
		)
	}

	state := inspectIPTablesPreparation(output)

	switch {
	case state.chainCount == 0 && state.anchorCount == 0:
		return createIPTablesPreparation(ctx, runner, command)

	case state.chainCount != 1:
		return fmt.Errorf(
			"GitGate chain %s is ambiguous: found %d declarations",
			linuxIPTablesChain,
			state.chainCount,
		)

	case state.anchorCount != 1:
		return fmt.Errorf(
			"GitGate INPUT anchor is missing or ambiguous: found %d matching rules",
			state.anchorCount,
		)
	}

	for _, rule := range state.chainRules {
		if !isGitGateIPTablesRule(rule) {
			return fmt.Errorf(
				"GitGate chain %s contains a rule without a GitGate ownership marker: %s",
				linuxIPTablesChain,
				rule,
			)
		}
	}

	return nil
}

type iptablesPreparationState struct {
	chainCount  int
	anchorCount int
	chainRules  []string
}

// normalizeIPTablesLine removes optional double quotes around individual
// tokens. iptables -S may quote comment values even when the original
// command supplied them without quotes.
func normalizeIPTablesLine(line string) string {
	fields := strings.Fields(line)

	for i, field := range fields {
		if len(field) >= 2 &&
			field[0] == '"' &&
			field[len(field)-1] == '"' {
			fields[i] = field[1 : len(field)-1]
		}
	}

	return strings.Join(fields, " ")
}

func inspectIPTablesPreparation(
	output string,
) iptablesPreparationState {
	state := iptablesPreparationState{}

	expectedAnchor := "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain

	for _, rawLine := range strings.Split(output, "\n") {
		line := normalizeIPTablesLine(rawLine)
		if line == "" {
			continue
		}

		if line == "-N "+linuxIPTablesChain {
			state.chainCount++
			continue
		}

		if line == expectedAnchor {
			state.anchorCount++
			continue
		}

		if strings.HasPrefix(
			line,
			"-A "+linuxIPTablesChain+" ",
		) {
			state.chainRules = append(state.chainRules, line)
		}
	}

	return state
}

func isGitGateIPTablesRule(line string) bool {
	fields := strings.Fields(normalizeIPTablesLine(line))

	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--comment" &&
			strings.HasPrefix(
				fields[i+1],
				linuxIPTablesRulePrefix,
			) {
			return true
		}
	}

	return false
}

func createIPTablesPreparation(
	ctx context.Context,
	runner LinuxCommandRunner,
	command string,
) error {
	if _, err := runner.Run(
		ctx,
		command,
		"-N",
		linuxIPTablesChain,
	); err != nil {
		return fmt.Errorf(
			"create GitGate chain %s: %w",
			linuxIPTablesChain,
			err,
		)
	}

	anchorArgs := []string{
		"-A",
		"INPUT",
		"-m",
		"comment",
		"--comment",
		linuxIPTablesAnchor,
		"-j",
		linuxIPTablesChain,
	}

	if _, err := runner.Run(
		ctx,
		command,
		anchorArgs...,
	); err != nil {
		_, rollbackErr := runner.Run(
			ctx,
			command,
			"-X",
			linuxIPTablesChain,
		)

		if rollbackErr != nil {
			return fmt.Errorf(
				"add GitGate INPUT anchor: %w; remove newly created chain: %v",
				err,
				rollbackErr,
			)
		}

		return fmt.Errorf(
			"add GitGate INPUT anchor: %w",
			err,
		)
	}

	return nil
}
