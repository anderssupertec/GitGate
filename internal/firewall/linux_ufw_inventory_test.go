package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type mockUFWInventoryRunner struct {
	args   []string
	output []byte
	err    error
	calls  int
}

func (m *mockUFWInventoryRunner) Run(
	_ context.Context,
	args ...string,
) ([]byte, error) {
	m.calls++
	m.args = append([]string(nil), args...)

	return m.output, m.err
}

func TestParseUFWInventory(t *testing.T) {
	output := `ufw allow proto tcp from 192.0.2.10 to any port 443
ufw allow proto udp from 2001:db8::10 to any port 5353 comment 'GitGate test rule'
ufw deny 22/tcp
ufw allow out on eth0 to 192.0.2.1
ufw route allow proto tcp from 192.0.2.10 to 192.0.2.20 port 8080
`

	inventory, err := ParseUFWInventory(output)
	if err != nil {
		t.Fatalf("ParseUFWInventory() error = %v", err)
	}

	if len(inventory.Rules) != 5 {
		t.Fatalf("rules = %d, want 5", len(inventory.Rules))
	}

	first := inventory.Rules[0]
	if first.Action != "allow" ||
		first.Direction != "in" ||
		first.Protocol != "tcp" ||
		first.From != "192.0.2.10" ||
		first.To != "any" ||
		first.ToPort != "443" {
		t.Fatalf("unexpected first rule: %+v", first)
	}

	second := inventory.Rules[1]
	if second.Comment != "GitGate test rule" {
		t.Errorf("comment = %q", second.Comment)
	}

	third := inventory.Rules[2]
	if third.Action != "deny" ||
		third.Protocol != "tcp" ||
		third.ToPort != "22" {
		t.Errorf("unexpected simple rule: %+v", third)
	}

	fourth := inventory.Rules[3]
	if fourth.Direction != "out" ||
		fourth.Interface != "eth0" {
		t.Errorf("unexpected outbound rule: %+v", fourth)
	}

	fifth := inventory.Rules[4]
	if !fifth.Route {
		t.Error("expected route rule")
	}
}

func TestParseUFWInventoryRejectsMalformedLines(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "missing command",
			input: "allow 443/tcp",
		},
		{
			name:  "unsupported action",
			input: "ufw delete 1",
		},
		{
			name:  "unterminated quote",
			input: `ufw allow 443/tcp comment 'unfinished`,
		},
		{
			name:  "invalid source address",
			input: "ufw allow from invalid-address to any port 443",
		},
		{
			name:  "invalid destination port",
			input: "ufw allow from 192.0.2.1 to any port 70000",
		},
		{
			name:  "unsupported protocol",
			input: "ufw allow proto icmp from 192.0.2.1 to any port 443",
		},
		{
			name:  "missing comment",
			input: "ufw allow 443/tcp comment",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseUFWInventory(tt.input); err == nil {
				t.Fatal("expected parsing error")
			}
		})
	}
}

func TestSplitUFWCommand(t *testing.T) {
	tokens, err := splitUFWCommand(
		`ufw allow 443/tcp comment 'GitGate temporary access'`,
	)
	if err != nil {
		t.Fatalf("splitUFWCommand() error = %v", err)
	}

	if len(tokens) != 5 {
		t.Fatalf("tokens = %#v", tokens)
	}

	if tokens[4] != "GitGate temporary access" {
		t.Errorf("comment token = %q", tokens[4])
	}
}

func TestUFWFirewallInspect(t *testing.T) {
	runner := &mockUFWInventoryRunner{
		output: []byte("ufw allow 443/tcp\n"),
	}

	firewall := &UFWFirewall{runner: runner}

	inventory, err := firewall.Inspect(context.Background())
	if err != nil {
		t.Fatalf("Inspect() error = %v", err)
	}

	if len(inventory.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(inventory.Rules))
	}

	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}

	if strings.Join(runner.args, " ") != "show added" {
		t.Fatalf("arguments = %v", runner.args)
	}
}

func TestUFWFirewallInspectReturnsCommandError(t *testing.T) {
	expected := errors.New("permission denied")
	runner := &mockUFWInventoryRunner{
		err: expected,
	}

	firewall := &UFWFirewall{runner: runner}

	_, err := firewall.Inspect(context.Background())
	if !errors.Is(err, expected) {
		t.Fatalf("Inspect() error = %v, want wrapped error", err)
	}
}

func TestUFWFirewallRejectsNilBackend(t *testing.T) {
	var firewall *UFWFirewall

	if _, err := firewall.Inspect(context.Background()); err == nil {
		t.Fatal("expected error for nil backend")
	}
}

func TestUFWFirewallRejectsNilRunner(t *testing.T) {
	firewall := &UFWFirewall{}

	if _, err := firewall.Inspect(context.Background()); err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestUFWFirewallRejectsNilContext(t *testing.T) {
	firewall := &UFWFirewall{
		runner: &mockUFWInventoryRunner{},
	}

	if _, err := firewall.Inspect(nil); err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestUFWRuleMatchesResource(t *testing.T) {
	resource := domain.Resource{
		ServerID:        "server-1",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}

	tests := []struct {
		name  string
		rule  string
		match bool
	}{
		{
			name:  "exact TCP rule",
			rule:  "ufw allow proto tcp from 192.0.2.10 to any port 443",
			match: true,
		},
		{
			name: "same source and port but UDP",
			rule: "ufw allow proto udp from 192.0.2.10 to any port 443",
		},
		{
			name: "different source",
			rule: "ufw allow proto tcp from 192.0.2.11 to any port 443",
		},
		{
			name: "different port",
			rule: "ufw allow proto tcp from 192.0.2.10 to any port 8443",
		},
		{
			name: "unrestricted source",
			rule: "ufw allow 443/tcp",
		},
		{
			name: "outbound rule",
			rule: "ufw allow out proto tcp from 192.0.2.10 to any port 443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inventory, err := ParseUFWInventory(tt.rule)
			if err != nil {
				t.Fatalf("ParseUFWInventory() error = %v", err)
			}

			got := inventory.Rules[0].MatchesResource(resource)
			if got != tt.match {
				t.Errorf("MatchesResource() = %v, want %v", got, tt.match)
			}
		})
	}
}
