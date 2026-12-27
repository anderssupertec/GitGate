package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type iptablesCommandCall struct {
	command string
	args    []string
}

type mockIPTablesCommandRunner struct {
	available map[string]bool
	outputs   map[string]string
	errors    map[string]error
	calls     []iptablesCommandCall
}

func newMockIPTablesCommandRunner() *mockIPTablesCommandRunner {
	return &mockIPTablesCommandRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
		},
		outputs: make(map[string]string),
		errors:  make(map[string]error),
	}
}

func iptablesCallKey(command string, args ...string) string {
	return command + " " + strings.Join(args, " ")
}

func (m *mockIPTablesCommandRunner) LookPath(
	command string,
) (string, error) {
	if m.available[command] {
		return "/usr/sbin/" + command, nil
	}

	return "", errors.New("command not found")
}

func (m *mockIPTablesCommandRunner) Run(
	_ context.Context,
	command string,
	args ...string,
) (string, error) {
	copiedArgs := append([]string(nil), args...)

	m.calls = append(m.calls, iptablesCommandCall{
		command: command,
		args:    copiedArgs,
	})

	key := iptablesCallKey(command, args...)

	if err := m.errors[key]; err != nil {
		return m.outputs[key], err
	}

	return m.outputs[key], nil
}

func prepareMockIPTablesRunner(
	t *testing.T,
	runner *mockIPTablesCommandRunner,
) {
	t.Helper()

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		"INPUT",
	)] = "-P INPUT ACCEPT\n" +
		"-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain +
		"\n"

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n"
}

func testIPTablesResource() domain.Resource {
	return domain.Resource{
		ServerID:        "123e4567-e89b-42d3-a456-426614174000",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}
}

func newTestIPTablesFirewall(
	t *testing.T,
	manager LinuxFirewallManager,
	runner LinuxCommandRunner,
) *IPTablesFirewall {
	t.Helper()

	fw, err := newIPTablesFirewall(manager, runner)
	if err != nil {
		t.Fatalf("newIPTablesFirewall() error = %v", err)
	}

	return fw
}

func TestNewIPTablesFirewallRejectsUnsupportedManager(t *testing.T) {
	_, err := newIPTablesFirewall(
		LinuxFirewallNFTables,
		newMockIPTablesCommandRunner(),
	)

	if err == nil {
		t.Fatal("expected error for unsupported manager")
	}
}

func TestNewIPTablesFirewallRejectsNilRunner(t *testing.T) {
	_, err := newIPTablesFirewall(
		LinuxFirewallIPTables,
		nil,
	)

	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestIPTablesFirewallAllowAddsOwnedRule(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	prepareMockIPTablesRunner(t, runner)

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	err := fw.Allow(context.Background(), testIPTablesResource())
	if err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if call.command != "iptables" {
			continue
		}

		if len(call.args) == 0 || call.args[0] != "-A" {
			continue
		}

		found = true

		if call.args[1] != linuxIPTablesChain {
			t.Fatalf(
				"append chain = %q, want %q",
				call.args[1],
				linuxIPTablesChain,
			)
		}

		if !containsString(call.args, "-j") ||
			!containsString(call.args, "ACCEPT") {
			t.Fatalf("unexpected rule arguments: %v", call.args)
		}

		if !containsString(call.args, "--comment") {
			t.Fatalf("rule has no ownership marker: %v", call.args)
		}
	}

	if !found {
		t.Fatal("Allow() did not append a firewall rule")
	}
}

func TestIPTablesFirewallAllowIsIdempotent(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	prepareMockIPTablesRunner(t, runner)

	rule, err := makeLinuxIPTablesRule(testIPTablesResource())
	if err != nil {
		t.Fatalf("makeLinuxIPTablesRule() error = %v", err)
	}

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n" +
		linuxIPTablesRuleLine(rule.args) +
		"\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "-A" {
			t.Fatal("Allow() appended a duplicate rule")
		}
	}
}

func TestIPTablesFirewallAllowRejectsDuplicateOwnedRules(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	prepareMockIPTablesRunner(t, runner)

	rule, err := makeLinuxIPTablesRule(testIPTablesResource())
	if err != nil {
		t.Fatalf("makeLinuxIPTablesRule() error = %v", err)
	}

	line := linuxIPTablesRuleLine(rule.args)

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n" +
		line + "\n" +
		line + "\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error for duplicate owned rules")
	}
}

func TestIPTablesFirewallDenyRemovesOwnedRule(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	prepareMockIPTablesRunner(t, runner)

	rule, err := makeLinuxIPTablesRule(testIPTablesResource())
	if err != nil {
		t.Fatalf("makeLinuxIPTablesRule() error = %v", err)
	}

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n" +
		linuxIPTablesRuleLine(rule.args) +
		"\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Deny(context.Background(), testIPTablesResource()); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "-D" {
			found = true

			if call.args[1] != linuxIPTablesChain {
				t.Fatalf(
					"delete chain = %q, want %q",
					call.args[1],
					linuxIPTablesChain,
				)
			}
		}
	}

	if !found {
		t.Fatal("Deny() did not delete the owned rule")
	}
}

func TestIPTablesFirewallDenyPreservesUnownedRules(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	prepareMockIPTablesRunner(t, runner)

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n" +
		"-A " + linuxIPTablesChain +
		" -s 198.51.100.20 -p tcp -m tcp --dport 22 -j ACCEPT\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Deny(context.Background(), testIPTablesResource()); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "-D" {
			t.Fatalf(
				"Deny() attempted to delete an unowned rule: %v",
				call.args,
			)
		}
	}
}

func TestIPTablesFirewallRejectsMissingAnchor(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		"INPUT",
	)] = "-P INPUT ACCEPT\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error when GitGate anchor is missing")
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 &&
			(call.args[0] == "-A" || call.args[0] == "-D") {
			t.Fatalf(
				"backend modified firewall without an anchor: %v",
				call,
			)
		}
	}
}

func TestIPTablesFirewallRejectsDuplicateAnchors(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	anchor := "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		"INPUT",
	)] = anchor + "\n" + anchor + "\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error for duplicate anchors")
	}
}

func TestIPTablesFirewallRejectsMissingChain(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		"INPUT",
	)] = "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain +
		"\n"

	runner.outputs[iptablesCallKey(
		"iptables",
		"-S",
		linuxIPTablesChain,
	)] = ""

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error for missing GitGate chain")
	}
}

func TestIPTablesFirewallUsesIP6TablesForIPv6(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	anchor := "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain

	runner.outputs[iptablesCallKey(
		"ip6tables",
		"-S",
		"INPUT",
	)] = anchor + "\n"

	runner.outputs[iptablesCallKey(
		"ip6tables",
		"-S",
		linuxIPTablesChain,
	)] = "-N " + linuxIPTablesChain + "\n"

	resource := testIPTablesResource()
	resource.SourceIP = netip.MustParseAddr("2001:db8::10")

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTablesNFT,
		runner,
	)

	if err := fw.Allow(context.Background(), resource); err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if call.command == "ip6tables" &&
			len(call.args) > 0 &&
			call.args[0] == "-A" {
			found = true
		}

		if call.command == "iptables" {
			t.Fatalf("IPv6 resource unexpectedly used iptables: %v", call)
		}
	}

	if !found {
		t.Fatal("IPv6 resource did not use ip6tables")
	}
}

func TestIPTablesFirewallRejectsUnavailableCommand(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	runner.available["iptables"] = false

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error for unavailable iptables")
	}

	if len(runner.calls) != 0 {
		t.Fatalf(
			"backend executed commands despite unavailable binary: %v",
			runner.calls,
		)
	}
}

func TestIPTablesFirewallRejectsInvalidResources(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*domain.Resource)
	}{
		{
			name: "empty server ID",
			modify: func(resource *domain.Resource) {
				resource.ServerID = ""
			},
		},
		{
			name: "invalid source IP",
			modify: func(resource *domain.Resource) {
				resource.SourceIP = netip.Addr{}
			},
		},
		{
			name: "unspecified source IP",
			modify: func(resource *domain.Resource) {
				resource.SourceIP = netip.MustParseAddr("0.0.0.0")
			},
		},
		{
			name: "multicast source IP",
			modify: func(resource *domain.Resource) {
				resource.SourceIP = netip.MustParseAddr("224.0.0.1")
			},
		},
		{
			name: "zero destination port",
			modify: func(resource *domain.Resource) {
				resource.DestinationPort = 0
			},
		},
		{
			name: "unsupported protocol",
			modify: func(resource *domain.Resource) {
				resource.Protocol = "icmp"
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := newMockIPTablesCommandRunner()
			fw := newTestIPTablesFirewall(
				t,
				LinuxFirewallIPTables,
				runner,
			)

			resource := testIPTablesResource()
			test.modify(&resource)

			if err := fw.Allow(context.Background(), resource); err == nil {
				t.Fatal("Allow() expected validation error")
			}

			if len(runner.calls) != 0 {
				t.Fatalf(
					"invalid resource executed firewall commands: %v",
					runner.calls,
				)
			}
		})
	}
}

func TestIPTablesFirewallRejectsNilContext(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(nil, testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected error for nil context")
	}

	if err := fw.Deny(nil, testIPTablesResource()); err == nil {
		t.Fatal("Deny() expected error for nil context")
	}
}

func TestIPTablesFirewallPropagatesCommandError(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	runner.errors[iptablesCallKey(
		"iptables",
		"-S",
		"INPUT",
	)] = errors.New("permission denied")

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Allow(context.Background(), testIPTablesResource()); err == nil {
		t.Fatal("Allow() expected command error")
	}
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}

	return false
}
