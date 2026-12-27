package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	linuxIPTablesChain      = "GITGATE_IN"
	linuxIPTablesAnchor     = "GitGate:anchor:v1"
	linuxIPTablesRulePrefix = "GitGate:rule:"
)

var ErrUnsupportedLinuxFirewall = errors.New(
	"Linux iptables firewall backend is supported only on Linux",
)

// IPTablesFirewall manages rules in a preconfigured GitGate-owned chain.
// It never creates chains or modifies administrator-managed rules.
type IPTablesFirewall struct {
	manager LinuxFirewallManager
	runner  LinuxCommandRunner
}

// linuxIPTablesRuleIdentity uniquely identifies a GitGate firewall rule.
type linuxIPTablesRuleIdentity struct {
	ServerID        string `json:"server_id"`
	SourceIP        string `json:"source_ip"`
	Protocol        string `json:"protocol"`
	DestinationPort uint16 `json:"destination_port"`
}

// NewIPTablesFirewall creates an iptables backend using the system command runner.
// The GitGate chain and INPUT anchor must already exist.
func NewIPTablesFirewall(
	manager LinuxFirewallManager,
) (*IPTablesFirewall, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupportedLinuxFirewall
	}

	return newIPTablesFirewall(
		manager,
		SystemLinuxCommandRunner{},
	)
}

func newIPTablesFirewall(
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
) (*IPTablesFirewall, error) {
	if manager != LinuxFirewallIPTables &&
		manager != LinuxFirewallIPTablesNFT {
		return nil, fmt.Errorf(
			"unsupported iptables firewall manager %q",
			manager,
		)
	}

	if runner == nil {
		return nil, errors.New("Linux command runner is required")
	}

	return &IPTablesFirewall{
		manager: manager,
		runner:  runner,
	}, nil
}

// Allow adds an idempotent GitGate-owned ACCEPT rule.
func (f *IPTablesFirewall) Allow(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	rule, err := makeLinuxIPTablesRule(resource)
	if err != nil {
		return err
	}

	command := linuxIPTablesCommand(rule.sourceIP)

	if err := f.ensurePrepared(ctx, command); err != nil {
		return err
	}

	output, err := f.runner.Run(
		ctx,
		command,
		"-S",
		linuxIPTablesChain,
	)
	if err != nil {
		return fmt.Errorf("inspect GitGate iptables chain: %w", err)
	}

	expected := linuxIPTablesRuleLine(rule.args)

	matches := countLinuxIPTablesRule(output, expected)
	if matches > 1 {
		return fmt.Errorf(
			"multiple identical GitGate rules exist for %s",
			rule.marker,
		)
	}

	if matches == 1 {
		return nil
	}

	args := append(
		[]string{"-A", linuxIPTablesChain},
		rule.args...,
	)

	if _, err := f.runner.Run(ctx, command, args...); err != nil {
		return fmt.Errorf(
			"add GitGate iptables rule: %w",
			err,
		)
	}

	return nil
}

// Deny removes only the exact GitGate-owned rule.
func (f *IPTablesFirewall) Deny(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	rule, err := makeLinuxIPTablesRule(resource)
	if err != nil {
		return err
	}

	command := linuxIPTablesCommand(rule.sourceIP)

	if err := f.ensurePrepared(ctx, command); err != nil {
		return err
	}

	output, err := f.runner.Run(
		ctx,
		command,
		"-S",
		linuxIPTablesChain,
	)
	if err != nil {
		return fmt.Errorf("inspect GitGate iptables chain: %w", err)
	}

	expected := linuxIPTablesRuleLine(rule.args)
	matches := countLinuxIPTablesRule(output, expected)

	for i := 0; i < matches; i++ {
		args := append(
			[]string{"-D", linuxIPTablesChain},
			rule.args...,
		)

		if _, err := f.runner.Run(ctx, command, args...); err != nil {
			return fmt.Errorf(
				"remove GitGate iptables rule: %w",
				err,
			)
		}
	}

	return nil
}

func (f *IPTablesFirewall) validate(ctx context.Context) error {
	if f == nil || f.runner == nil {
		return errors.New("Linux iptables firewall backend is not initialized")
	}

	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if f.manager != LinuxFirewallIPTables &&
		f.manager != LinuxFirewallIPTablesNFT {
		return fmt.Errorf(
			"unsupported iptables firewall manager %q",
			f.manager,
		)
	}

	return nil
}

func (f *IPTablesFirewall) ensurePrepared(
	ctx context.Context,
	command string,
) error {
	if _, err := f.runner.LookPath(command); err != nil {
		return fmt.Errorf(
			"required firewall command %q is unavailable: %w",
			command,
			err,
		)
	}

	input, err := f.runner.Run(ctx, command, "-S", "INPUT")
	if err != nil {
		return fmt.Errorf("inspect INPUT chain: %w", err)
	}

	anchor := "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain

	anchorCount := countLinuxIPTablesRule(input, anchor)
	if anchorCount != 1 {
		return fmt.Errorf(
			"GitGate INPUT anchor is not prepared or is ambiguous: found %d matching rules",
			anchorCount,
		)
	}

	chain, err := f.runner.Run(
		ctx,
		command,
		"-S",
		linuxIPTablesChain,
	)
	if err != nil {
		return fmt.Errorf(
			"inspect GitGate chain %s: %w",
			linuxIPTablesChain,
			err,
		)
	}

	declaration := "-N " + linuxIPTablesChain
	if countLinuxIPTablesRule(chain, declaration) != 1 {
		return fmt.Errorf(
			"GitGate chain %s is missing or has an invalid declaration",
			linuxIPTablesChain,
		)
	}

	return nil
}

type linuxIPTablesRule struct {
	sourceIP netip.Addr
	marker   string
	args     []string
}

func makeLinuxIPTablesRule(
	resource domain.Resource,
) (linuxIPTablesRule, error) {
	if strings.TrimSpace(resource.ServerID) == "" {
		return linuxIPTablesRule{}, errors.New(
			"firewall resource has an empty server ID",
		)
	}

	if !resource.SourceIP.IsValid() {
		return linuxIPTablesRule{}, errors.New(
			"firewall resource has an invalid source IP",
		)
	}

	if resource.SourceIP.Zone() != "" {
		return linuxIPTablesRule{}, errors.New(
			"firewall source IP must not contain a zone identifier",
		)
	}

	sourceIP := resource.SourceIP.Unmap()

	if sourceIP.IsUnspecified() {
		return linuxIPTablesRule{}, errors.New(
			"firewall source IP must not be unspecified",
		)
	}

	if sourceIP.IsMulticast() {
		return linuxIPTablesRule{}, errors.New(
			"firewall source IP must not be multicast",
		)
	}

	if resource.DestinationPort == 0 {
		return linuxIPTablesRule{}, errors.New(
			"firewall destination port must be between 1 and 65535",
		)
	}

	protocol := string(resource.Protocol)
	switch resource.Protocol {
	case domain.ProtocolTCP, domain.ProtocolUDP:
	default:
		return linuxIPTablesRule{}, fmt.Errorf(
			"unsupported firewall protocol %q",
			resource.Protocol,
		)
	}

	identity := linuxIPTablesRuleIdentity{
		ServerID:        resource.ServerID,
		SourceIP:        sourceIP.String(),
		Protocol:        protocol,
		DestinationPort: resource.DestinationPort,
	}

	encoded, err := json.Marshal(identity)
	if err != nil {
		return linuxIPTablesRule{}, fmt.Errorf(
			"encode iptables rule identity: %w",
			err,
		)
	}

	sum := sha256.Sum256(encoded)
	marker := linuxIPTablesRulePrefix + hex.EncodeToString(sum[:])

	args := []string{
		"-s", sourceIP.String(),
		"-p", protocol,
		"-m", protocol,
		"--dport", strconv.Itoa(int(resource.DestinationPort)),
		"-m", "comment",
		"--comment", marker,
		"-j", "ACCEPT",
	}

	return linuxIPTablesRule{
		sourceIP: sourceIP,
		marker:   marker,
		args:     args,
	}, nil
}

func linuxIPTablesCommand(sourceIP netip.Addr) string {
	if sourceIP.Is6() {
		return "ip6tables"
	}

	return "iptables"
}

func linuxIPTablesRuleLine(args []string) string {
	fields := make([]string, 0, len(args)+2)
	fields = append(fields, "-A", linuxIPTablesChain)
	fields = append(fields, args...)

	return strings.Join(fields, " ")
}

func countLinuxIPTablesRule(output, expected string) int {
	expected = strings.Join(strings.Fields(expected), " ")

	count := 0

	for _, line := range strings.Split(output, "\n") {
		if strings.Join(strings.Fields(line), " ") == expected {
			count++
		}
	}

	return count
}
