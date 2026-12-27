package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type nftablesBackendCommandCall struct {
	command string
	args    []string
}

type mockNFTablesBackendCommandRunner struct {
	available bool
	outputs   map[string]string
	errors    map[string]error
	calls     []nftablesBackendCommandCall
}

func newMockNFTablesBackendCommandRunner() *mockNFTablesBackendCommandRunner {
	return &mockNFTablesBackendCommandRunner{
		available: true,
		outputs:   make(map[string]string),
		errors:    make(map[string]error),
	}
}

func nftablesBackendCallKey(command string, args ...string) string {
	return command + " " + strings.Join(args, " ")
}

func (m *mockNFTablesBackendCommandRunner) LookPath(
	command string,
) (string, error) {
	if command == "nft" && m.available {
		return "/usr/sbin/nft", nil
	}

	return "", errors.New("command not found")
}

func (m *mockNFTablesBackendCommandRunner) Run(
	_ context.Context,
	command string,
	args ...string,
) (string, error) {
	copiedArgs := append([]string(nil), args...)

	m.calls = append(m.calls, nftablesBackendCommandCall{
		command: command,
		args:    copiedArgs,
	})

	key := nftablesBackendCallKey(command, args...)

	if err := m.errors[key]; err != nil {
		return m.outputs[key], err
	}

	return m.outputs[key], nil
}

func nftablesBackendPreparedTableOutput() string {
	return `table inet gitgate {
	comment "GitGate:table:v1"
	chain input {
		type filter hook input priority filter; policy accept;
		comment "GitGate:chain:v1"
	}
}`
}

func nftablesBackendRuleLine(
	rule nftablesRule,
	handle uint64,
) string {
	return "  " + rule.expression +
		" counter packets 0 bytes 0 accept comment \"" +
		rule.marker +
		"\" # handle " + strconv.FormatUint(handle, 10)
}

func nftablesBackendRuleListOutput(
	rules ...struct {
		rule   nftablesRule
		handle uint64
	},
) string {
	var builder strings.Builder

	builder.WriteString(nftablesBackendPreparedTableOutput())
	builder.WriteString("\n")

	for _, item := range rules {
		builder.WriteString(nftablesBackendRuleLine(
			item.rule,
			item.handle,
		))
		builder.WriteString("\n")
	}

	return builder.String()
}

func prepareMockNFTablesBackendRunner(
	runner *mockNFTablesBackendCommandRunner,
) {
	runner.outputs[nftablesBackendCallKey(
		"nft",
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = nftablesBackendPreparedTableOutput()

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)] = nftablesBackendPreparedTableOutput()
}

func testNFTablesBackendResource() domain.Resource {
	return domain.Resource{
		ServerID:        "123e4567-e89b-42d3-a456-426614174000",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}
}

func newTestNFTablesBackendFirewall(
	t *testing.T,
	runner LinuxCommandRunner,
) *NFTablesFirewall {
	t.Helper()

	fw, err := newNFTablesFirewall(runner)
	if err != nil {
		t.Fatalf("newNFTablesFirewall() error = %v", err)
	}

	return fw
}

func TestNewNFTablesFirewallRejectsNilRunner(t *testing.T) {
	_, err := newNFTablesFirewall(nil)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestNFTablesFirewallAllowAddsOwnedRule(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	fw := newTestNFTablesBackendFirewall(t, runner)

	err := fw.Allow(context.Background(), testNFTablesBackendResource())
	if err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if call.command != "nft" ||
			len(call.args) == 0 ||
			call.args[0] != "add" {
			continue
		}

		found = true

		if !containsString(call.args, linuxNFTablesTable) ||
			!containsString(call.args, linuxNFTablesChain) {
			t.Fatalf("unexpected nftables target: %v", call.args)
		}

		if !containsString(call.args, "accept") ||
			!containsString(call.args, "comment") {
			t.Fatalf("rule has no ACCEPT verdict or marker: %v", call.args)
		}
	}

	if !found {
		t.Fatal("Allow() did not add a firewall rule")
	}
}

func TestNFTablesFirewallAllowIsIdempotent(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	rule, err := makeNFTablesRule(testNFTablesBackendResource())
	if err != nil {
		t.Fatalf("makeNFTablesRule() error = %v", err)
	}

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)] = nftablesBackendRuleListOutput(
		struct {
			rule   nftablesRule
			handle uint64
		}{
			rule:   rule,
			handle: 17,
		},
	)

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(
		context.Background(),
		testNFTablesBackendResource(),
	); err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "add" {
			t.Fatal("Allow() added a duplicate rule")
		}
	}
}

func TestNFTablesFirewallAllowRejectsDuplicateRules(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	rule, err := makeNFTablesRule(testNFTablesBackendResource())
	if err != nil {
		t.Fatalf("makeNFTablesRule() error = %v", err)
	}

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)] = nftablesBackendRuleListOutput(
		struct {
			rule   nftablesRule
			handle uint64
		}{rule: rule, handle: 17},
		struct {
			rule   nftablesRule
			handle uint64
		}{rule: rule, handle: 18},
	)

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(
		context.Background(),
		testNFTablesBackendResource(),
	); err == nil {
		t.Fatal("Allow() expected error for duplicate rules")
	}
}

func TestNFTablesFirewallDenyDeletesRuleByHandle(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	rule, err := makeNFTablesRule(testNFTablesBackendResource())
	if err != nil {
		t.Fatalf("makeNFTablesRule() error = %v", err)
	}

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)] = nftablesBackendRuleListOutput(
		struct {
			rule   nftablesRule
			handle uint64
		}{rule: rule, handle: 42},
	)

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Deny(
		context.Background(),
		testNFTablesBackendResource(),
	); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if len(call.args) == 0 || call.args[0] != "delete" {
			continue
		}

		found = true

		if !containsString(call.args, "handle") ||
			!containsString(call.args, "42") {
			t.Fatalf(
				"Deny() did not delete by expected handle: %v",
				call.args,
			)
		}
	}

	if !found {
		t.Fatal("Deny() did not delete the owned rule")
	}
}

func TestNFTablesFirewallDenyPreservesUnrelatedRules(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"-a",
		"list",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
	)] = nftablesBackendPreparedTableOutput() +
		"\n  ip saddr 198.51.100.20 tcp dport 22 " +
		"counter packets 0 bytes 0 accept comment \"administrator\" # handle 9\n"

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Deny(
		context.Background(),
		testNFTablesBackendResource(),
	); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "delete" {
			t.Fatalf(
				"Deny() attempted to delete an unrelated rule: %v",
				call.args,
			)
		}
	}
}

func TestNFTablesFirewallRejectsMissingPreparation(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = `table inet gitgate {
	chain input {
		type filter hook input priority filter; policy accept;
		comment "GitGate:chain:v1"
	}
}`

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(
		context.Background(),
		testNFTablesBackendResource(),
	); err == nil {
		t.Fatal("Allow() expected error for missing table marker")
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 && call.args[0] == "add" {
			t.Fatalf(
				"backend modified unprepared firewall: %v",
				call,
			)
		}
	}
}

func TestNFTablesFirewallRejectsMissingCommand(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	runner.available = false

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(
		context.Background(),
		testNFTablesBackendResource(),
	); err == nil {
		t.Fatal("Allow() expected error for unavailable nft")
	}

	if len(runner.calls) != 0 {
		t.Fatalf(
			"backend executed commands without nft: %v",
			runner.calls,
		)
	}
}

func TestNFTablesFirewallUsesIPv6(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	resource := testNFTablesBackendResource()
	resource.SourceIP = netip.MustParseAddr("2001:db8::10")

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(context.Background(), resource); err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	found := false

	for _, call := range runner.calls {
		if len(call.args) == 0 || call.args[0] != "add" {
			continue
		}

		found = true

		if !containsString(call.args, "ip6") {
			t.Fatalf(
				"IPv6 resource did not use ip6 expression: %v",
				call.args,
			)
		}

		if containsString(call.args, "ip") {
			t.Fatalf(
				"IPv6 resource unexpectedly used IPv4 expression: %v",
				call.args,
			)
		}
	}

	if !found {
		t.Fatal("IPv6 resource did not add a rule")
	}
}

func TestNFTablesFirewallRejectsInvalidResources(t *testing.T) {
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
			runner := newMockNFTablesBackendCommandRunner()
			fw := newTestNFTablesBackendFirewall(t, runner)

			resource := testNFTablesBackendResource()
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

func TestNFTablesFirewallRejectsNilContext(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(nil, testNFTablesBackendResource()); err == nil {
		t.Fatal("Allow() expected error for nil context")
	}

	if err := fw.Deny(nil, testNFTablesBackendResource()); err == nil {
		t.Fatal("Deny() expected error for nil context")
	}
}

func TestNFTablesFirewallPropagatesCommandError(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()

	runner.errors[nftablesBackendCallKey(
		"nft",
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = errors.New("permission denied")

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Allow(
		context.Background(),
		testNFTablesBackendResource(),
	); err == nil {
		t.Fatal("Allow() expected command error")
	}
}

func TestParseNFTablesRuleHandle(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    uint64
		wantErr bool
	}{
		{
			name: "valid handle",
			line: "ip saddr 192.0.2.1 tcp dport 443 accept # handle 17",
			want: 17,
		},
		{
			name:    "missing handle",
			line:    "ip saddr 192.0.2.1 tcp dport 443 accept",
			wantErr: true,
		},
		{
			name:    "invalid handle",
			line:    "ip saddr 192.0.2.1 tcp dport 443 accept # handle invalid",
			wantErr: true,
		},
		{
			name:    "zero handle",
			line:    "ip saddr 192.0.2.1 tcp dport 443 accept # handle 0",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseNFTablesRuleHandle(test.line)

			if test.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}

				return
			}

			if err != nil {
				t.Fatalf(
					"parseNFTablesRuleHandle() error = %v",
					err,
				)
			}

			if got != test.want {
				t.Fatalf(
					"parseNFTablesRuleHandle() = %d, want %d",
					got,
					test.want,
				)
			}
		})
	}
}
