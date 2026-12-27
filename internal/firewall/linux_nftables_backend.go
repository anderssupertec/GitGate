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

var ErrUnsupportedNFTablesFirewall = errors.New(
	"native nftables firewall backend is supported only on Linux",
)

// NFTablesFirewall manages rules in the preconfigured GitGate-owned
// native nftables input chain.
//
// It never creates tables or chains and never modifies administrator-owned
// firewall objects.
type NFTablesFirewall struct {
	runner LinuxCommandRunner
}

type nftablesRuleIdentity struct {
	ServerID        string `json:"server_id"`
	SourceIP        string `json:"source_ip"`
	Protocol        string `json:"protocol"`
	DestinationPort uint16 `json:"destination_port"`
}

type nftablesRule struct {
	sourceIP   netip.Addr
	marker     string
	args       []string
	expression string
}

// NewNFTablesFirewall creates a native nftables backend.
//
// The GitGate table and input chain must already have been prepared by
// PrepareNFTablesFirewall.
func NewNFTablesFirewall() (*NFTablesFirewall, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupportedNFTablesFirewall
	}

	return newNFTablesFirewall(SystemLinuxCommandRunner{})
}

func newNFTablesFirewall(
	runner LinuxCommandRunner,
) (*NFTablesFirewall, error) {
	if runner == nil {
		return nil, errors.New("Linux command runner is required")
	}

	return &NFTablesFirewall{
		runner: runner,
	}, nil
}

// Allow adds an idempotent GitGate-owned nftables ACCEPT rule.
func (f *NFTablesFirewall) Allow(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	rule, err := makeNFTablesRule(resource)
	if err != nil {
		return err
	}

	if err := f.ensurePrepared(ctx); err != nil {
		return err
	}

	output, err := f.listRules(ctx)
	if err != nil {
		return err
	}

	handles, err := inspectNFTablesRules(output, rule)
	if err != nil {
		return err
	}

	if len(handles) > 1 {
		return fmt.Errorf(
			"multiple identical GitGate nftables rules exist for %s",
			rule.marker,
		)
	}

	if len(handles) == 1 {
		return nil
	}

	args := []string{
		"add",
		"rule",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	}

	args = append(args, rule.args...)

	if _, err := f.runner.Run(ctx, "nft", args...); err != nil {
		return fmt.Errorf(
			"add GitGate nftables rule: %w",
			err,
		)
	}

	return nil
}

// Deny removes only the exact GitGate-owned nftables rule.
//
// Rules are deleted by their nftables handles. No unrelated rule is removed.
func (f *NFTablesFirewall) Deny(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx); err != nil {
		return err
	}

	rule, err := makeNFTablesRule(resource)
	if err != nil {
		return err
	}

	if err := f.ensurePrepared(ctx); err != nil {
		return err
	}

	output, err := f.listRules(ctx)
	if err != nil {
		return err
	}

	handles, err := inspectNFTablesRules(output, rule)
	if err != nil {
		return err
	}

	for _, handle := range handles {
		if _, err := f.runner.Run(
			ctx,
			"nft",
			"delete",
			"rule",
			"inet",
			linuxNFTablesTable,
			linuxNFTablesChain,
			"handle",
			strconv.FormatUint(handle, 10),
		); err != nil {
			return fmt.Errorf(
				"remove GitGate nftables rule with handle %d: %w",
				handle,
				err,
			)
		}
	}

	return nil
}

func (f *NFTablesFirewall) validate(ctx context.Context) error {
	if f == nil || f.runner == nil {
		return errors.New(
			"native nftables firewall backend is not initialized",
		)
	}

	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	return nil
}

func (f *NFTablesFirewall) ensurePrepared(
	ctx context.Context,
) error {
	if _, err := f.runner.LookPath("nft"); err != nil {
		return fmt.Errorf(
			"required firewall command nft is unavailable: %w",
			err,
		)
	}

	if err := validateNFTablesPreparation(ctx, f.runner); err != nil {
		return fmt.Errorf(
			"GitGate nftables infrastructure is not prepared: %w",
			err,
		)
	}

	return nil
}

func (f *NFTablesFirewall) listRules(
	ctx context.Context,
) (string, error) {
	output, err := f.runner.Run(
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
		return "", fmt.Errorf(
			"inspect GitGate nftables rules: %w",
			err,
		)
	}

	return output, nil
}

func makeNFTablesRule(
	resource domain.Resource,
) (nftablesRule, error) {
	if strings.TrimSpace(resource.ServerID) == "" {
		return nftablesRule{}, errors.New(
			"firewall resource has an empty server ID",
		)
	}

	if !resource.SourceIP.IsValid() {
		return nftablesRule{}, errors.New(
			"firewall resource has an invalid source IP",
		)
	}

	if resource.SourceIP.Zone() != "" {
		return nftablesRule{}, errors.New(
			"firewall source IP must not contain a zone identifier",
		)
	}

	sourceIP := resource.SourceIP.Unmap()

	if sourceIP.IsUnspecified() {
		return nftablesRule{}, errors.New(
			"firewall source IP must not be unspecified",
		)
	}

	if sourceIP.IsMulticast() {
		return nftablesRule{}, errors.New(
			"firewall source IP must not be multicast",
		)
	}

	if resource.DestinationPort == 0 {
		return nftablesRule{}, errors.New(
			"firewall destination port must be between 1 and 65535",
		)
	}

	switch resource.Protocol {
	case domain.ProtocolTCP, domain.ProtocolUDP:
	default:
		return nftablesRule{}, fmt.Errorf(
			"unsupported firewall protocol %q",
			resource.Protocol,
		)
	}

	identity := nftablesRuleIdentity{
		ServerID:        resource.ServerID,
		SourceIP:        sourceIP.String(),
		Protocol:        string(resource.Protocol),
		DestinationPort: resource.DestinationPort,
	}

	encoded, err := json.Marshal(identity)
	if err != nil {
		return nftablesRule{}, fmt.Errorf(
			"encode nftables rule identity: %w",
			err,
		)
	}

	sum := sha256.Sum256(encoded)
	marker := linuxNFTablesRulePrefix + hex.EncodeToString(sum[:])

	addressFamily := "ip"
	if sourceIP.Is6() {
		addressFamily = "ip6"
	}

	port := strconv.Itoa(int(resource.DestinationPort))

	args := []string{
		addressFamily,
		"saddr",
		sourceIP.String(),
		string(resource.Protocol),
		"dport",
		port,
		"counter",
		"accept",
		"comment",
		`"` + marker + `"`,
	}

	expression := strings.Join(
		[]string{
			addressFamily,
			"saddr",
			sourceIP.String(),
			string(resource.Protocol),
			"dport",
			port,
		},
		" ",
	)

	return nftablesRule{
		sourceIP:   sourceIP,
		marker:     marker,
		args:       args,
		expression: expression,
	}, nil
}

// inspectNFTablesRules returns handles of rules matching the exact
// GitGate marker and expected resource expression.
//
// A marker attached to an unexpected expression is treated as a conflict.
func inspectNFTablesRules(
	output string,
	rule nftablesRule,
) ([]uint64, error) {
	handles := make([]uint64, 0)

	expectedComment := `comment "` + rule.marker + `"`

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)

		if !strings.Contains(line, expectedComment) {
			continue
		}

		if !strings.Contains(line, rule.expression) ||
			!strings.Contains(line, " accept ") &&
				!strings.Contains(line, " accept comment ") {
			return nil, fmt.Errorf(
				"GitGate nftables rule marker %s is attached to an unexpected rule",
				rule.marker,
			)
		}

		handle, err := parseNFTablesRuleHandle(line)
		if err != nil {
			return nil, fmt.Errorf(
				"inspect GitGate nftables rule %s: %w",
				rule.marker,
				err,
			)
		}

		handles = append(handles, handle)
	}

	return handles, nil
}

func parseNFTablesRuleHandle(line string) (uint64, error) {
	const marker = "# handle "

	index := strings.LastIndex(line, marker)
	if index == -1 {
		return 0, errors.New("rule has no nftables handle")
	}

	value := strings.TrimSpace(line[index+len(marker):])
	if value == "" {
		return 0, errors.New("rule has an empty nftables handle")
	}

	handle, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf(
			"invalid nftables rule handle %q: %w",
			value,
			err,
		)
	}

	if handle == 0 {
		return 0, errors.New("nftables rule handle must be positive")
	}

	return handle, nil
}
