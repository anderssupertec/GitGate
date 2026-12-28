package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const linuxSecureRulePrefix = "GitGate:secure:"

type LinuxPermanentAllowedPort struct {
	Protocol domain.Protocol
	Port     uint16
}

type linuxSecureRule struct {
	name string
	args []string
}

var linuxSecureCommonRules = []linuxSecureRule{
	{
		name: "established",
		args: []string{"ct", "state", "established,related", "accept"},
	},
	{
		name: "loopback",
		args: []string{"iifname", "lo", "accept"},
	},
	{
		name: "icmp",
		args: []string{"meta", "l4proto", "icmp", "accept"},
	},
	{
		name: "icmpv6",
		args: []string{"meta", "l4proto", "ipv6-icmp", "accept"},
	},
}

var ErrUnsupportedLinuxSecureFirewall = errors.New(
	"Linux secure firewall mode is supported only on Linux",
)

// ApplyLinuxSecureFirewall applies a default-deny policy to the selected
// Linux firewall backend. Existing administrator rules are not preserved.
// The operation is safe to repeat.
func ApplyLinuxSecureFirewall(
	ctx context.Context,
	manager LinuxFirewallManager,
	ports []LinuxPermanentAllowedPort,
) error {
	if runtime.GOOS != "linux" {
		return ErrUnsupportedLinuxSecureFirewall
	}

	return applyLinuxSecureFirewall(
		ctx,
		manager,
		ports,
		SystemLinuxCommandRunner{},
	)
}

func applyLinuxSecureFirewall(
	ctx context.Context,
	manager LinuxFirewallManager,
	ports []LinuxPermanentAllowedPort,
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

	rules, err := makeLinuxSecureRules(ports)
	if err != nil {
		return err
	}

	switch manager {
	case LinuxFirewallNFTables, LinuxFirewallIPTablesNFT:
		if manager == LinuxFirewallIPTablesNFT {
			if err := validateIPTablesNFTFrontends(ctx, runner); err != nil {
				return fmt.Errorf("validate iptables-nft frontends: %w", err)
			}
		}
		return applyNFTablesSecurePolicy(ctx, rules, runner)

	case LinuxFirewallIPTables:
		return applyIPTablesSecurePolicy(ctx, rules, runner)

	default:
		return fmt.Errorf("unsupported Linux firewall backend %q", manager)
	}
}

func makeLinuxSecureRules(
	ports []LinuxPermanentAllowedPort,
) ([]linuxSecureRule, error) {
	rules := append([]linuxSecureRule(nil), linuxSecureCommonRules...)
	seen := make(map[LinuxPermanentAllowedPort]struct{}, len(ports))

	for _, entry := range ports {
		switch entry.Protocol {
		case domain.ProtocolTCP, domain.ProtocolUDP:
		default:
			return nil, fmt.Errorf(
				"unsupported permanent port protocol %q",
				entry.Protocol,
			)
		}

		if entry.Port == 0 {
			return nil, errors.New("permanent port must be between 1 and 65535")
		}

		if _, exists := seen[entry]; exists {
			return nil, fmt.Errorf(
				"duplicate permanent port %s/%d",
				entry.Protocol,
				entry.Port,
			)
		}
		seen[entry] = struct{}{}

		rules = append(rules, linuxSecureRule{
			name: fmt.Sprintf("%s-%d", entry.Protocol, entry.Port),
			args: []string{
				string(entry.Protocol),
				"dport",
				strconv.Itoa(int(entry.Port)),
				"accept",
			},
		})
	}

	return rules, nil
}

func applyNFTablesSecurePolicy(
	ctx context.Context,
	rules []linuxSecureRule,
	runner LinuxCommandRunner,
) error {
	if _, err := runner.LookPath("nft"); err != nil {
		return fmt.Errorf(
			"required firewall command nft is unavailable: %w",
			err,
		)
	}

	if err := validateNFTablesPreparationForSecureMode(ctx, runner); err != nil {
		return fmt.Errorf(
			"GitGate nftables infrastructure is not prepared: %w",
			err,
		)
	}

	output, err := runner.Run(
		ctx,
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)
	if err != nil {
		return fmt.Errorf("inspect GitGate nftables rules: %w", err)
	}

	if err := validateNFTablesSecureChainRules(output); err != nil {
		return err
	}

	for _, rule := range rules {
		marker := linuxSecureRulePrefix + rule.name
		if strings.Contains(output, `comment "`+marker+`"`) {
			continue
		}

		args := []string{
			"insert",
			"rule",
			"inet",
			linuxNFTablesTable,
			linuxNFTablesChain,
		}
		args = append(args, rule.args...)
		args = append(args, "comment", `"`+marker+`"`)

		if _, err := runner.Run(ctx, "nft", args...); err != nil {
			return fmt.Errorf(
				"add secure nftables rule %q: %w",
				rule.name,
				err,
			)
		}
	}

	policyArgs := []string{
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"policy",
		"drop",
		";",
		"}",
	}
	if _, err := runner.Run(ctx, "nft", policyArgs...); err != nil {
		return fmt.Errorf(
			"set GitGate nftables input policy to drop: %w",
			err,
		)
	}

	return nil
}

// validateNFTablesSecureChainRules rejects rules without GitGate ownership
// markers. nft -a adds a handle to every rule, which distinguishes rule
// expressions from chain declarations and comments.
func validateNFTablesSecureChainRules(output string) error {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)

		if !strings.Contains(line, "# handle ") {
			continue
		}

		if strings.Contains(line, `comment "`+linuxNFTablesRulePrefix) ||
			strings.Contains(line, `comment "`+linuxSecureRulePrefix) {
			continue
		}

		return fmt.Errorf(
			"GitGate nftables chain contains a rule without a GitGate ownership marker; remove or migrate it before enabling Secure Mode: %s",
			line,
		)
	}

	return nil
}

func applyIPTablesSecurePolicy(
	ctx context.Context,
	rules []linuxSecureRule,
	runner LinuxCommandRunner,
) error {
	commands := []string{"iptables", "ip6tables"}

	for _, command := range commands {
		if _, err := runner.LookPath(command); err != nil {
			return fmt.Errorf(
				"required firewall command %s is unavailable: %w",
				command,
				err,
			)
		}
	}

	for _, command := range commands {
		position := 1

		for _, rule := range linuxSecureRulesForIPTables(command, rules) {
			if err := moveIPTablesInputRule(
				ctx,
				runner,
				command,
				position,
				rule.args,
			); err != nil {
				return fmt.Errorf(
					"install secure %s rule %q: %w",
					command,
					rule.name,
					err,
				)
			}
			position++
		}

		anchorArgs := []string{
			"-m",
			"comment",
			"--comment",
			linuxIPTablesAnchor,
			"-j",
			linuxIPTablesChain,
		}

		if err := moveIPTablesInputRule(
			ctx,
			runner,
			command,
			position,
			anchorArgs,
		); err != nil {
			return fmt.Errorf(
				"install GitGate %s INPUT anchor: %w",
				command,
				err,
			)
		}
		position++

		dropArgs := []string{
			"-m",
			"comment",
			"--comment",
			linuxSecureRulePrefix + "terminal",
			"-j",
			"DROP",
		}

		if err := moveIPTablesInputRule(
			ctx,
			runner,
			command,
			position,
			dropArgs,
		); err != nil {
			return fmt.Errorf(
				"install terminal Secure Mode DROP rule in %s INPUT: %w",
				command,
				err,
			)
		}
	}

	// Change the default policies only after the managed rules and the
	// terminal DROP rules have been installed in both address families.
	for _, command := range commands {
		if _, err := runner.Run(
			ctx,
			command,
			"-P",
			"INPUT",
			"DROP",
		); err != nil {
			return fmt.Errorf(
				"set %s INPUT policy to DROP: %w",
				command,
				err,
			)
		}
	}

	return nil
}

func moveIPTablesInputRule(
	ctx context.Context,
	runner LinuxCommandRunner,
	command string,
	position int,
	ruleArgs []string,
) error {
	checkArgs := append([]string{"-C", "INPUT"}, ruleArgs...)
	deleteArgs := append([]string{"-D", "INPUT"}, ruleArgs...)

	// Remove every existing copy so repeated Secure Mode application
	// cannot leave duplicate managed rules behind.
	for {
		if _, err := runner.Run(ctx, command, checkArgs...); err != nil {
			break
		}

		if _, err := runner.Run(ctx, command, deleteArgs...); err != nil {
			return fmt.Errorf("remove existing managed rule: %w", err)
		}
	}

	insertArgs := []string{
		"-I",
		"INPUT",
		strconv.Itoa(position),
	}
	insertArgs = append(insertArgs, ruleArgs...)

	if _, err := runner.Run(ctx, command, insertArgs...); err != nil {
		return fmt.Errorf(
			"insert managed rule at position %d: %w",
			position,
			err,
		)
	}

	return nil
}

func linuxSecureRulesForIPTables(
	command string,
	rules []linuxSecureRule,
) []linuxSecureRule {
	result := make([]linuxSecureRule, 0, len(rules))

	for _, rule := range rules {
		var args []string

		switch rule.name {
		case "icmp":
			if command != "iptables" {
				continue
			}
			args = []string{"-p", "icmp"}

		case "icmpv6":
			if command != "ip6tables" {
				continue
			}
			args = []string{"-p", "ipv6-icmp"}

		case "established":
			args = []string{
				"-m", "conntrack",
				"--ctstate", "ESTABLISHED,RELATED",
			}

		case "loopback":
			args = []string{"-i", "lo"}

		default:
			args = []string{
				"-p", rule.args[0],
				"-m", rule.args[0],
				"--dport", rule.args[2],
			}
		}

		args = append(
			args,
			"-m", "comment",
			"--comment", linuxSecureRulePrefix+rule.name,
			"-j", "ACCEPT",
		)

		result = append(result, linuxSecureRule{
			name: rule.name,
			args: args,
		})
	}

	return result
}
