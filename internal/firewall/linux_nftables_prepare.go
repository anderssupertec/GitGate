package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
)

const (
	linuxNFTablesTable       = "gitgate"
	linuxNFTablesChain       = "input"
	linuxNFTablesTableMarker = "GitGate:table:v1"
	linuxNFTablesChainMarker = "GitGate:chain:v1"
	linuxNFTablesRulePrefix  = "GitGate:rule:"
)

var ErrUnsupportedNFTablesPreparation = errors.New(
	"native nftables preparation is supported only on Linux",
)

// PrepareNFTablesFirewall prepares the GitGate-owned native nftables table
// and input base chain.
//
// It does not flush the ruleset, modify other tables, or change existing
// firewall policies.
func PrepareNFTablesFirewall(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return ErrUnsupportedNFTablesPreparation
	}

	return prepareNFTablesFirewall(
		ctx,
		SystemLinuxCommandRunner{},
	)
}

func prepareNFTablesFirewall(
	ctx context.Context,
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

	if _, err := runner.LookPath("nft"); err != nil {
		return fmt.Errorf(
			"required firewall command nft is unavailable: %w",
			err,
		)
	}

	tables, err := runner.Run(ctx, "nft", "list", "tables")
	if err != nil {
		return fmt.Errorf("inspect nftables tables: %w", err)
	}

	if !hasNFTablesTable(tables, linuxNFTablesTable) {
		return createNFTablesPreparation(ctx, runner)
	}

	return validateNFTablesPreparationForSecureMode(ctx, runner)
}

func hasNFTablesTable(output, name string) bool {
	expected := "table inet " + name

	for _, rawLine := range strings.Split(output, "\n") {
		if strings.Join(strings.Fields(rawLine), " ") == expected {
			return true
		}
	}

	return false
}

func createNFTablesPreparation(
	ctx context.Context,
	runner LinuxCommandRunner,
) error {
	tableArgs := []string{
		"add",
		"table",
		"inet",
		linuxNFTablesTable,
		"{",
		"comment",
		`"` + linuxNFTablesTableMarker + `"`,
		";",
		"}",
	}

	if _, err := runner.Run(ctx, "nft", tableArgs...); err != nil {
		return fmt.Errorf(
			"create GitGate nftables table: %w",
			err,
		)
	}

	chainArgs := []string{
		"add",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"type",
		"filter",
		"hook",
		"input",
		"priority",
		"filter",
		";",
		"policy",
		"accept",
		";",
		"comment",
		`"` + linuxNFTablesChainMarker + `"`,
		";",
		"}",
	}

	if _, err := runner.Run(ctx, "nft", chainArgs...); err != nil {
		_, rollbackErr := runner.Run(
			ctx,
			"nft",
			"delete",
			"table",
			"inet",
			linuxNFTablesTable,
		)

		if rollbackErr != nil {
			return fmt.Errorf(
				"create GitGate nftables input chain: %w; "+
					"remove newly created table: %v",
				err,
				rollbackErr,
			)
		}

		return fmt.Errorf(
			"create GitGate nftables input chain: %w",
			err,
		)
	}

	return validateNFTablesPreparationForSecureMode(ctx, runner)
}

// validateNFTablesPreparation is used by Preserve Mode.
// It deliberately requires an accept policy.
func validateNFTablesPreparation(
	ctx context.Context,
	runner LinuxCommandRunner,
) error {
	return validateNFTablesPreparationPolicy(ctx, runner, false)
}

// validateNFTablesPreparationForSecureMode accepts either policy so that
// an already-secured GitGate chain remains valid on subsequent starts.
func validateNFTablesPreparationForSecureMode(
	ctx context.Context,
	runner LinuxCommandRunner,
) error {
	return validateNFTablesPreparationPolicy(ctx, runner, true)
}

func validateNFTablesPreparationPolicy(
	ctx context.Context,
	runner LinuxCommandRunner,
	allowDrop bool,
) error {
	output, err := runner.Run(
		ctx,
		"nft",
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)
	if err != nil {
		return fmt.Errorf(
			"inspect GitGate nftables table: %w",
			err,
		)
	}

	if !containsNFTablesMarker(output, linuxNFTablesTableMarker) {
		return fmt.Errorf(
			"nftables table inet %s exists without the GitGate ownership marker",
			linuxNFTablesTable,
		)
	}

	chain, err := inspectNFTablesInputChain(output)
	if err != nil {
		return err
	}

	if !chain.exists {
		return fmt.Errorf(
			"GitGate nftables input chain inet %s %s is missing",
			linuxNFTablesTable,
			linuxNFTablesChain,
		)
	}

	if !chain.validHook {
		return fmt.Errorf(
			"GitGate nftables chain %s does not have the expected input filter hook",
			linuxNFTablesChain,
		)
	}

	validPolicy := chain.validPolicy
	if allowDrop {
		validPolicy = validPolicy || chain.validDropPolicy
	}

	if !validPolicy {
		if allowDrop {
			return fmt.Errorf(
				"GitGate nftables chain %s must have an accept or drop policy",
				linuxNFTablesChain,
			)
		}

		return fmt.Errorf(
			"GitGate nftables chain %s must have an accept policy",
			linuxNFTablesChain,
		)
	}

	if !chain.owned {
		return fmt.Errorf(
			"GitGate nftables chain %s is missing its ownership marker",
			linuxNFTablesChain,
		)
	}

	return nil
}

func containsNFTablesMarker(output, marker string) bool {
	expected := `comment "` + marker + `"`

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)

		if line == expected {
			return true
		}
	}

	return false
}

type nftablesChainState struct {
	exists          bool
	validHook       bool
	validPolicy     bool
	validDropPolicy bool
	owned           bool
}

func inspectNFTablesInputChain(
	output string,
) (nftablesChainState, error) {
	state := nftablesChainState{}

	lines := strings.Split(output, "\n")
	chainHeader := "chain " + linuxNFTablesChain + " {"
	chainCount := 0

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])

		if line != chainHeader {
			continue
		}

		chainCount++

		if chainCount > 1 {
			return state, fmt.Errorf(
				"duplicate GitGate nftables chain %s",
				linuxNFTablesChain,
			)
		}

		state.exists = true

		depth := strings.Count(line, "{") -
			strings.Count(line, "}")

		chainEnd := -1

		for j := i + 1; j < len(lines); j++ {
			chainLine := strings.TrimSpace(lines[j])

			depth += strings.Count(chainLine, "{")
			depth -= strings.Count(chainLine, "}")

			if depth < 0 {
				return state, errors.New(
					"GitGate nftables chain has an invalid declaration",
				)
			}

			if depth == 0 {
				chainEnd = j
				break
			}
		}

		if chainEnd == -1 {
			return state, errors.New(
				"GitGate nftables chain has an incomplete declaration",
			)
		}

		for _, rawChainLine := range lines[i+1 : chainEnd] {
			chainLine := strings.TrimSpace(rawChainLine)

			if strings.HasPrefix(
				chainLine,
				"type filter hook input priority ",
			) {
				state.validHook = true
			}

			if strings.Contains(chainLine, "policy accept;") {
				state.validPolicy = true
			}

			if strings.Contains(chainLine, "policy drop;") {
				state.validDropPolicy = true
			}

			if chainLine == `comment "`+linuxNFTablesChainMarker+`"` {
				state.owned = true
			}
		}

		i = chainEnd
	}

	return state, nil
}
