package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type secureCommandCall struct {
	command string
	args    []string
}

type mockSecureRunner struct {
	available map[string]bool
	outputs   map[string]string
	errors    map[string]error
	matches   map[string]int
	calls     []secureCommandCall
}

func newMockSecureRunner() *mockSecureRunner {
	return &mockSecureRunner{
		available: map[string]bool{
			"nft":       true,
			"iptables":  true,
			"ip6tables": true,
		},
		outputs: make(map[string]string),
		errors:  make(map[string]error),
		matches: make(map[string]int),
	}
}

func secureCallKey(command string, args ...string) string {
	return command + " " + strings.Join(args, " ")
}

func (m *mockSecureRunner) LookPath(command string) (string, error) {
	if m.available[command] {
		return "/usr/sbin/" + command, nil
	}
	return "", errors.New("command not found")
}

func (m *mockSecureRunner) Run(
	_ context.Context,
	command string,
	args ...string,
) (string, error) {
	copied := append([]string(nil), args...)
	m.calls = append(m.calls, secureCommandCall{
		command: command,
		args:    copied,
	})

	key := secureCallKey(command, args...)
	if err := m.errors[key]; err != nil {
		return m.outputs[key], err
	}

	switch {
	case len(args) > 0 && args[0] == "-C":
		if m.matches[key] > 0 {
			return m.outputs[key], nil
		}
		return m.outputs[key], errors.New("rule not found")

	case len(args) > 0 && args[0] == "-D":
		checkArgs := append([]string{"-C"}, args[1:]...)
		checkKey := secureCallKey(command, checkArgs...)

		if m.matches[checkKey] == 0 {
			return m.outputs[key], errors.New("rule not found")
		}

		m.matches[checkKey]--
		return m.outputs[key], nil

	default:
		return m.outputs[key], nil
	}
}

func securePreparedNFTablesTable(policy string) string {
	return `table inet gitgate {
        comment "` + linuxNFTablesTableMarker + `"
        chain input {
                type filter hook input priority filter; policy ` + policy + `;
                comment "` + linuxNFTablesChainMarker + `"
        }
}
`
}

func TestMakeLinuxSecureRules(t *testing.T) {
	rules, err := makeLinuxSecureRules([]LinuxPermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
		{Protocol: domain.ProtocolUDP, Port: 53},
	})
	if err != nil {
		t.Fatalf("makeLinuxSecureRules() error = %v", err)
	}

	if len(rules) != len(linuxSecureCommonRules)+2 {
		t.Fatalf("rule count = %d", len(rules))
	}
}

func TestMakeLinuxSecureRulesRejectsInvalidPorts(t *testing.T) {
	tests := []struct {
		name  string
		ports []LinuxPermanentAllowedPort
	}{
		{
			name: "zero port",
			ports: []LinuxPermanentAllowedPort{
				{Protocol: domain.ProtocolTCP, Port: 0},
			},
		},
		{
			name: "unsupported protocol",
			ports: []LinuxPermanentAllowedPort{
				{Protocol: "icmp", Port: 80},
			},
		},
		{
			name: "duplicate port",
			ports: []LinuxPermanentAllowedPort{
				{Protocol: domain.ProtocolTCP, Port: 22},
				{Protocol: domain.ProtocolTCP, Port: 22},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := makeLinuxSecureRules(test.ports); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestApplyNFTablesSecurePolicy(t *testing.T) {
	runner := newMockSecureRunner()
	runner.outputs[secureCallKey(
		"nft", "list", "table", "inet", linuxNFTablesTable,
	)] = securePreparedNFTablesTable("accept")
	runner.outputs[secureCallKey(
		"nft", "-a", "list", "chain", "inet",
		linuxNFTablesTable, linuxNFTablesChain,
	)] = "chain input {\n}\n"

	err := applyNFTablesSecurePolicy(
		context.Background(),
		[]linuxSecureRule{
			linuxSecureCommonRules[0],
			linuxSecureCommonRules[1],
		},
		runner,
	)
	if err != nil {
		t.Fatalf("applyNFTablesSecurePolicy() error = %v", err)
	}

	if len(runner.calls) != 5 {
		t.Fatalf(
			"command count = %d, want 5; calls: %+v",
			len(runner.calls),
			runner.calls,
		)
	}

	expected := []string{
		secureCallKey(
			"nft",
			"list", "table", "inet", linuxNFTablesTable,
		),
		secureCallKey(
			"nft",
			"-a", "list", "chain", "inet",
			linuxNFTablesTable, linuxNFTablesChain,
		),
		secureCallKey(
			"nft",
			"insert", "rule", "inet",
			linuxNFTablesTable, linuxNFTablesChain,
			"ct", "state", "established,related", "accept",
			"comment", `"GitGate:secure:established"`,
		),
		secureCallKey(
			"nft",
			"insert", "rule", "inet",
			linuxNFTablesTable, linuxNFTablesChain,
			"iifname", "lo", "accept",
			"comment", `"GitGate:secure:loopback"`,
		),
		secureCallKey(
			"nft",
			"chain", "inet", linuxNFTablesTable,
			linuxNFTablesChain, "{", "policy", "drop", ";", "}",
		),
	}

	for i, call := range runner.calls {
		actual := secureCallKey(call.command, call.args...)
		if actual != expected[i] {
			t.Errorf(
				"command %d = %q, want %q",
				i+1,
				actual,
				expected[i],
			)
		}
	}
}

func TestApplyIPTablesSecurePolicy(t *testing.T) {
	runner := newMockSecureRunner()

	err := applyIPTablesSecurePolicy(
		context.Background(),
		[]linuxSecureRule{
			linuxSecureCommonRules[0],
			linuxSecureCommonRules[1],
			linuxSecureCommonRules[2],
			linuxSecureCommonRules[3],
			{
				name: "tcp-22",
				args: []string{"tcp", "dport", "22", "accept"},
			},
		},
		runner,
	)
	if err != nil {
		t.Fatalf("applyIPTablesSecurePolicy() error = %v", err)
	}

	for _, command := range []string{"iptables", "ip6tables"} {
		found := false
		for _, call := range runner.calls {
			if call.command == command &&
				secureCallKey(call.command, call.args...) ==
					secureCallKey(command, "-P", "INPUT", "DROP") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s default DROP policy was not applied", command)
		}
	}
}

func TestMoveIPTablesInputRuleRemovesAllDuplicates(t *testing.T) {
	runner := newMockSecureRunner()
	command := "iptables"
	ruleArgs := []string{
		"-m",
		"comment",
		"--comment",
		"GitGate:secure:terminal",
		"-j",
		"DROP",
	}

	checkArgs := append([]string{"-C", "INPUT"}, ruleArgs...)
	checkKey := secureCallKey(command, checkArgs...)
	runner.matches[checkKey] = 3

	err := moveIPTablesInputRule(
		context.Background(),
		runner,
		command,
		5,
		ruleArgs,
	)
	if err != nil {
		t.Fatalf("moveIPTablesInputRule() error = %v", err)
	}

	if runner.matches[checkKey] != 0 {
		t.Errorf(
			"remaining duplicate rules = %d, want 0",
			runner.matches[checkKey],
		)
	}

	deleteCount := 0
	insertIndex := -1

	for i, call := range runner.calls {
		if call.command != command {
			continue
		}

		switch {
		case len(call.args) > 0 && call.args[0] == "-D":
			deleteCount++

		case len(call.args) > 0 && call.args[0] == "-I":
			insertIndex = i

			if secureCallKey(call.command, call.args...) != secureCallKey(
				command,
				append([]string{"-I", "INPUT", "5"}, ruleArgs...)...,
			) {
				t.Errorf("unexpected insertion command: %+v", call)
			}
		}
	}

	if deleteCount != 3 {
		t.Errorf("delete command count = %d, want 3", deleteCount)
	}

	if insertIndex == -1 {
		t.Fatal("managed rule was not inserted")
	}

	if insertIndex != len(runner.calls)-1 {
		t.Errorf("insert command index = %d, want last command", insertIndex)
	}
}

func TestApplyIPTablesSecurePolicyRejectsMissingIPv6Command(t *testing.T) {
	runner := newMockSecureRunner()
	runner.available["ip6tables"] = false

	err := applyIPTablesSecurePolicy(
		context.Background(),
		linuxSecureCommonRules,
		runner,
	)
	if err == nil {
		t.Fatal("expected error when ip6tables is unavailable")
	}

	if len(runner.calls) != 0 {
		t.Fatalf("firewall was modified despite missing command: %+v", runner.calls)
	}
}

func TestApplyLinuxSecureFirewallRejectsInvalidArguments(t *testing.T) {
	runner := newMockSecureRunner()

	if err := applyLinuxSecureFirewall(
		nil,
		LinuxFirewallNFTables,
		nil,
		runner,
	); err == nil {
		t.Fatal("expected nil-context error")
	}

	if err := applyLinuxSecureFirewall(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		nil,
	); err == nil {
		t.Fatal("expected nil-runner error")
	}
}
