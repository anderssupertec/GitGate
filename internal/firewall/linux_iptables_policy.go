package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

var ErrUnsupportedIPTablesPolicySnapshot = errors.New(
	"iptables policy collection is supported only on Linux",
)

func CollectIPTablesPolicySnapshot(
	ctx context.Context,
	manager LinuxFirewallManager,
) (PolicySnapshot, error) {
	if runtime.GOOS != "linux" {
		return PolicySnapshot{}, ErrUnsupportedIPTablesPolicySnapshot
	}

	return collectIPTablesPolicySnapshot(
		ctx,
		manager,
		SystemLinuxCommandRunner{},
	)
}

func collectIPTablesPolicySnapshot(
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
	if manager != LinuxFirewallIPTables &&
		manager != LinuxFirewallIPTablesNFT {
		return PolicySnapshot{}, fmt.Errorf(
			"unsupported iptables manager %q", manager,
		)
	}

	snapshot := PolicySnapshot{
		Backend:    string(manager),
		CapturedAt: time.Now().UTC(),
	}

	families := []struct {
		command     string
		saveCommand string
		name        string
	}{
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

	complete := true

	for _, family := range families {
		if _, err := runner.LookPath(family.command); err != nil {
			return snapshot, fmt.Errorf(
				"required firewall command %s is unavailable: %w",
				family.command,
				err,
			)
		}
		if _, err := runner.LookPath(family.saveCommand); err != nil {
			return snapshot, fmt.Errorf(
				"required firewall command %s is unavailable: %w",
				family.saveCommand,
				err,
			)
		}

		version, err := runner.Run(ctx, family.command, "-V")
		if err != nil {
			return snapshot, fmt.Errorf(
				"inspect %s backend: %w", family.command, err,
			)
		}

		detected, err := parseIPTablesBackend(version)
		if err != nil {
			return snapshot, fmt.Errorf(
				"inspect %s backend: %w", family.command, err,
			)
		}
		if detected != manager {
			return snapshot, fmt.Errorf(
				"%s uses backend %q, expected %q",
				family.command,
				detected,
				manager,
			)
		}

		output, err := runner.Run(
			ctx,
			family.saveCommand,
			"-c",
			"-t", "filter",
		)
		if err != nil {
			return snapshot, fmt.Errorf(
				"collect %s filter policy: %w",
				family.saveCommand,
				err,
			)
		}

		profile, familyComplete, err := parseIPTablesPolicyProfile(
			output,
			family.name,
		)
		if err != nil {
			return snapshot, fmt.Errorf(
				"parse %s filter policy: %w",
				family.saveCommand,
				err,
			)
		}

		snapshot.Profiles = append(snapshot.Profiles, profile)
		if !familyComplete {
			complete = false
		}
	}

	snapshot.Complete = complete && len(snapshot.Profiles) == 2
	return snapshot, nil
}

func parseIPTablesPolicyProfile(
	output string,
	family string,
) (PolicyProfile, bool, error) {
	profile := PolicyProfile{
		Name:                    "iptables/" + family + "/filter/INPUT",
		Enabled:                 true,
		CanChangeInboundDefault: true,
		DefaultOrigin:           PolicyOriginLocal,
	}

	complete := true
	inputFound := false
	filterFound := false
	gitGateChainFound := false

	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if line == "*filter" {
			if filterFound {
				complete = false
			}
			filterFound = true
			continue
		}
		if strings.HasPrefix(line, "*") {
			complete = false
			continue
		}
		if line == "COMMIT" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if strings.HasPrefix(fields[0], "[") {
			if !strings.HasSuffix(fields[0], "]") ||
				len(fields) < 2 ||
				!validIPTablesCounters(fields[0]) {
				complete = false
				continue
			}
			fields = fields[1:]
		}

		switch {
		case strings.HasPrefix(fields[0], ":"):
			chain := strings.TrimPrefix(fields[0], ":")
			if len(fields) < 2 {
				complete = false
				continue
			}

			switch chain {
			case "INPUT":
				if inputFound {
					complete = false
					continue
				}
				inputFound = true

				switch fields[1] {
				case "ACCEPT":
					profile.InboundDefault = PolicyActionAllow
				case "DROP":
					profile.InboundDefault = PolicyActionBlock
				default:
					complete = false
				}

			case "FORWARD", "OUTPUT":
				// Built-in chains unrelated to inbound host traffic.

			case linuxIPTablesChain:
				gitGateChainFound = true

			default:
				// Custom chains require control-flow analysis.
				complete = false
			}

		case fields[0] == "-A":
			rule, chain, isAnchor, supported := parseIPTablesPolicyRule(fields)
			if !supported {
				complete = false
				continue
			}
			if isAnchor {
				continue
			}
			if chain != "INPUT" && chain != linuxIPTablesChain {
				complete = false
				continue
			}

			profile.Rules = append(profile.Rules, rule)

		default:
			complete = false
		}
	}

	if !filterFound || !inputFound {
		complete = false
	}

	if !gitGateChainFound {
		for _, rawLine := range strings.Split(output, "\n") {
			if strings.Contains(rawLine, linuxIPTablesChain) {
				complete = false
				break
			}
		}
	}

	return profile, complete, nil
}

func validIPTablesCounters(value string) bool {
	if len(value) < 5 ||
		value[0] != '[' ||
		value[len(value)-1] != ']' {
		return false
	}

	counters := strings.Split(value[1:len(value)-1], ":")
	if len(counters) != 2 {
		return false
	}

	for _, counter := range counters {
		if counter == "" {
			return false
		}
		if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
			return false
		}
	}

	return true
}

func parseIPTablesPolicyRule(
	fields []string,
) (PolicyRule, string, bool, bool) {
	if len(fields) < 4 || fields[0] != "-A" {
		return PolicyRule{}, "", false, false
	}

	chain := fields[1]
	if chain == "" {
		return PolicyRule{}, "", false, false
	}

	rule := PolicyRule{
		ID:           "rule:" + strconv.Itoa(iptablesRuleLineIdentity(fields)),
		Name:         "iptables rule",
		Direction:    PolicyDirectionInbound,
		Enabled:      true,
		Origin:       PolicyOriginLocal,
		CanDisable:   true,
		AnyProtocol:  true,
		AnyLocalPort: true,
	}

	var protocolSet bool
	var portSet bool
	var target string
	var comment string

	for i := 2; i < len(fields); i++ {
		switch fields[i] {
		case "!":
			return PolicyRule{}, chain, false, false

		case "-p", "--protocol":
			if i+1 >= len(fields) || protocolSet {
				return PolicyRule{}, chain, false, false
			}
			i++
			switch fields[i] {
			case "tcp":
				rule.Protocol = domain.ProtocolTCP
			case "udp":
				rule.Protocol = domain.ProtocolUDP
			default:
				return PolicyRule{}, chain, false, false
			}
			rule.AnyProtocol = false
			protocolSet = true

		case "--dport", "--destination-port":
			if i+1 >= len(fields) || portSet || !protocolSet {
				return PolicyRule{}, chain, false, false
			}
			i++
			port, err := strconv.ParseUint(fields[i], 10, 16)
			if err != nil || port == 0 {
				return PolicyRule{}, chain, false, false
			}
			rule.LocalPorts = []uint16{uint16(port)}
			rule.AnyLocalPort = false
			portSet = true

		case "-m":
			if i+1 >= len(fields) {
				return PolicyRule{}, chain, false, false
			}
			i++
			switch fields[i] {
			case "tcp", "udp", "comment":
			default:
				return PolicyRule{}, chain, false, false
			}

		case "--comment":
			if i+1 >= len(fields) || comment != "" {
				return PolicyRule{}, chain, false, false
			}
			i++
			comment = strings.Trim(fields[i], `"'`)

		case "-s", "--source", "-d", "--destination":
			if i+1 >= len(fields) {
				return PolicyRule{}, chain, false, false
			}
			i++

		case "-j", "--jump":
			if i+1 >= len(fields) || target != "" {
				return PolicyRule{}, chain, false, false
			}
			i++
			target = strings.ToUpper(fields[i])

		default:
			return PolicyRule{}, chain, false, false
		}
	}

	if target == linuxIPTablesChain && chain == "INPUT" {
		return PolicyRule{}, chain, true, true
	}

	switch target {
	case "ACCEPT":
		rule.Action = PolicyActionAllow
	case "DROP", "REJECT":
		rule.Action = PolicyActionBlock
	default:
		return PolicyRule{}, chain, false, false
	}

	if comment != "" {
		rule.Name = comment
	}

	return rule, chain, false, true
}

func iptablesRuleLineIdentity(fields []string) int {
	value := 0
	for _, field := range fields {
		for _, char := range field {
			value = value*31 + int(char)
		}
	}
	if value < 0 {
		value = -value
	}
	return value
}
