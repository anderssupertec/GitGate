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

func applyIPTablesSecurePolicy(
	ctx context.Context,
	rules []linuxSecureRule,
	runner LinuxCommandRunner,
) error {
	for _, command := range []string{"iptables", "ip6tables"} {
		if _, err := runner.LookPath(command); err != nil {
			return fmt.Errorf(
				"required firewall command %s is unavailable: %w",
				command,
				err,
			)
		}
	}

	for _, command := range []string{"iptables", "ip6tables"} {
		for _, rule := range linuxSecureRulesForIPTables(command, rules) {
			checkArgs := append([]string{"-C", "INPUT"}, rule.args...)

			if _, err := runner.Run(ctx, command, checkArgs...); err == nil {
				continue
			}

			insertArgs := append([]string{"-I", "INPUT", "1"}, rule.args...)
			if _, err := runner.Run(ctx, command, insertArgs...); err != nil {
				return fmt.Errorf(
					"add secure %s rule %q: %w",
					command,
					rule.name,
					err,
				)
			}
		}

		anchorArgs := []string{
			"-m",
			"comment",
			"--comment",
			linuxIPTablesAnchor,
			"-j",
			linuxIPTablesChain,
		}

		checkAnchorArgs := append([]string{"-C", "INPUT"}, anchorArgs...)
		if _, err := runner.Run(ctx, command, checkAnchorArgs...); err != nil {
			insertAnchorArgs := append(
				[]string{"-I", "INPUT", "1"},
				anchorArgs...,
			)
			if _, err := runner.Run(
				ctx,
				command,
				insertAnchorArgs...,
			); err != nil {
				return fmt.Errorf(
					"restore GitGate %s INPUT anchor: %w",
					command,
					err,
				)
			}
		}
	}

	// Change the default policies only after all allow rules and anchors
	// have been installed.
	for _, command := range []string{"iptables", "ip6tables"} {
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

func linuxSecureRulesForIPTables(
	command string,
	rules []linuxSecureRule,
) []linuxSecureRule {
	result := make([]linuxSecureRule, 0, len(rules))

	for _, rule := range rules {
		switch rule.name {
		case "icmp":
			if command != "iptables" {
				continue
			}
			result = append(result, linuxSecureRule{
				name: rule.name,
				args: []string{"-p", "icmp", "-j", "ACCEPT"},
			})

		case "icmpv6":
			if command != "ip6tables" {
				continue
			}
			result = append(result, linuxSecureRule{
				name: rule.name,
				args: []string{"-p", "ipv6-icmp", "-j", "ACCEPT"},
			})

		case "established":
			result = append(result, linuxSecureRule{
				name: rule.name,
				args: []string{
					"-m", "conntrack",
					"--ctstate", "ESTABLISHED,RELATED",
					"-j", "ACCEPT",
				},
			})

		case "loopback":
			result = append(result, linuxSecureRule{
				name: rule.name,
				args: []string{"-i", "lo", "-j", "ACCEPT"},
			})

		default:
			result = append(result, linuxSecureRule{
				name: rule.name,
				args: []string{
					"-p", rule.args[0],
					"--dport", rule.args[2],
					"-j", "ACCEPT",
				},
			})
		}
	}

	return result
}
