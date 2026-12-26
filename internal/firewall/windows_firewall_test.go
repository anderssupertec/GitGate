package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type mockFirewallCommandRunner struct {
	operation string
	rule      windowsFirewallRule
	err       error
	calls     int
}

func (m *mockFirewallCommandRunner) Run(
	_ context.Context,
	operation string,
	rule windowsFirewallRule,
) error {
	m.calls++
	m.operation = operation
	m.rule = rule
	return m.err
}

func validWindowsFirewallResource() domain.Resource {
	return domain.Resource{
		ServerID:        "server-1",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}
}

func TestMakeWindowsFirewallRule(t *testing.T) {
	rule, err := makeWindowsFirewallRule(validWindowsFirewallResource())
	if err != nil {
		t.Fatalf("makeWindowsFirewallRule() error = %v", err)
	}

	if !strings.HasPrefix(rule.Name, windowsFirewallRulePrefix) {
		t.Errorf("rule name = %q, expected prefix %q", rule.Name, windowsFirewallRulePrefix)
	}
	if !strings.HasPrefix(rule.Description, windowsFirewallMarker) {
		t.Errorf("rule description = %q, expected marker %q", rule.Description, windowsFirewallMarker)
	}
	if rule.RemoteIP != "192.0.2.10" {
		t.Errorf("RemoteIP = %q, want %q", rule.RemoteIP, "192.0.2.10")
	}
	if rule.Protocol != 6 {
		t.Errorf("Protocol = %d, want 6", rule.Protocol)
	}
	if rule.LocalPort != 443 {
		t.Errorf("LocalPort = %d, want 443", rule.LocalPort)
	}
}

func TestMakeWindowsFirewallRuleUDPIPv6(t *testing.T) {
	resource := validWindowsFirewallResource()
	resource.SourceIP = netip.MustParseAddr("2001:db8::10")
	resource.Protocol = domain.ProtocolUDP
	resource.DestinationPort = 5353

	rule, err := makeWindowsFirewallRule(resource)
	if err != nil {
		t.Fatalf("makeWindowsFirewallRule() error = %v", err)
	}

	if rule.RemoteIP != "2001:db8::10" {
		t.Errorf("RemoteIP = %q, want %q", rule.RemoteIP, "2001:db8::10")
	}
	if rule.Protocol != 17 {
		t.Errorf("Protocol = %d, want 17", rule.Protocol)
	}
	if rule.LocalPort != 5353 {
		t.Errorf("LocalPort = %d, want 5353", rule.LocalPort)
	}
}

func TestMakeWindowsFirewallRuleIPv4MappedAddress(t *testing.T) {
	resource := validWindowsFirewallResource()
	resource.SourceIP = netip.MustParseAddr("::ffff:192.0.2.10")

	rule, err := makeWindowsFirewallRule(resource)
	if err != nil {
		t.Fatalf("makeWindowsFirewallRule() error = %v", err)
	}

	if rule.RemoteIP != "192.0.2.10" {
		t.Errorf("RemoteIP = %q, want normalized IPv4 address", rule.RemoteIP)
	}
}

func TestMakeWindowsFirewallRuleRejectsInvalidResources(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*domain.Resource)
		wantError string
	}{
		{
			name: "empty server ID",
			mutate: func(r *domain.Resource) {
				r.ServerID = ""
			},
			wantError: "empty server ID",
		},
		{
			name: "invalid source IP",
			mutate: func(r *domain.Resource) {
				r.SourceIP = netip.Addr{}
			},
			wantError: "invalid source IP",
		},
		{
			name: "unspecified source IP",
			mutate: func(r *domain.Resource) {
				r.SourceIP = netip.MustParseAddr("0.0.0.0")
			},
			wantError: "unspecified",
		},
		{
			name: "multicast source IP",
			mutate: func(r *domain.Resource) {
				r.SourceIP = netip.MustParseAddr("224.0.0.1")
			},
			wantError: "multicast",
		},
		{
			name: "scoped source IP",
			mutate: func(r *domain.Resource) {
				r.SourceIP = netip.MustParseAddr("fe80::1%eth0")
			},
			wantError: "zone identifier",
		},
		{
			name: "zero destination port",
			mutate: func(r *domain.Resource) {
				r.DestinationPort = 0
			},
			wantError: "destination port",
		},
		{
			name: "unsupported protocol",
			mutate: func(r *domain.Resource) {
				r.Protocol = "icmp"
			},
			wantError: "unsupported firewall protocol",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resource := validWindowsFirewallResource()
			tt.mutate(&resource)

			_, err := makeWindowsFirewallRule(resource)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantError)
			}
		})
	}
}

func TestMakeWindowsFirewallRuleIdentityIsStable(t *testing.T) {
	resource := validWindowsFirewallResource()

	first, err := makeWindowsFirewallRule(resource)
	if err != nil {
		t.Fatalf("first call error = %v", err)
	}

	second, err := makeWindowsFirewallRule(resource)
	if err != nil {
		t.Fatalf("second call error = %v", err)
	}

	if first.Name != second.Name {
		t.Errorf("rule names differ: %q != %q", first.Name, second.Name)
	}
	if first.Description != second.Description {
		t.Errorf("rule descriptions differ: %q != %q", first.Description, second.Description)
	}
}

func TestMakeWindowsFirewallRuleIdentityChangesWithResource(t *testing.T) {
	original := validWindowsFirewallResource()

	originalRule, err := makeWindowsFirewallRule(original)
	if err != nil {
		t.Fatalf("original rule error = %v", err)
	}

	changed := original
	changed.DestinationPort = 8443

	changedRule, err := makeWindowsFirewallRule(changed)
	if err != nil {
		t.Fatalf("changed rule error = %v", err)
	}

	if originalRule.Name == changedRule.Name {
		t.Fatal("different resources produced the same rule name")
	}
}

func TestWindowsFirewallAllow(t *testing.T) {
	runner := &mockFirewallCommandRunner{}
	firewall := &WindowsFirewall{runner: runner}

	err := firewall.Allow(context.Background(), validWindowsFirewallResource())
	if err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}
	if runner.operation != "allow" {
		t.Errorf("operation = %q, want %q", runner.operation, "allow")
	}
	if runner.rule.RemoteIP != "192.0.2.10" {
		t.Errorf("RemoteIP = %q, want %q", runner.rule.RemoteIP, "192.0.2.10")
	}
}

func TestWindowsFirewallAllowIsRepeatable(t *testing.T) {
	runner := &mockFirewallCommandRunner{}
	firewall := &WindowsFirewall{runner: runner}
	resource := validWindowsFirewallResource()

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatalf("first Allow() error = %v", err)
	}
	firstName := runner.rule.Name

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatalf("second Allow() error = %v", err)
	}

	if runner.calls != 2 {
		t.Errorf("runner calls = %d, want 2", runner.calls)
	}
	if runner.rule.Name != firstName {
		t.Errorf("rule name changed between calls: %q != %q", runner.rule.Name, firstName)
	}
}

func TestWindowsFirewallDeny(t *testing.T) {
	runner := &mockFirewallCommandRunner{}
	firewall := &WindowsFirewall{runner: runner}

	err := firewall.Deny(context.Background(), validWindowsFirewallResource())
	if err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}
	if runner.operation != "deny" {
		t.Errorf("operation = %q, want %q", runner.operation, "deny")
	}
}

func TestWindowsFirewallReturnsRunnerError(t *testing.T) {
	expected := errors.New("simulated PowerShell failure")
	runner := &mockFirewallCommandRunner{err: expected}
	firewall := &WindowsFirewall{runner: runner}

	err := firewall.Allow(context.Background(), validWindowsFirewallResource())
	if !errors.Is(err, expected) {
		t.Errorf("Allow() error = %v, want wrapped error %v", err, expected)
	}
}

func TestWindowsFirewallRejectsNilBackend(t *testing.T) {
	var firewall *WindowsFirewall

	if err := firewall.Allow(context.Background(), validWindowsFirewallResource()); err == nil {
		t.Fatal("Allow() expected error for nil backend")
	}

	if err := firewall.Deny(context.Background(), validWindowsFirewallResource()); err == nil {
		t.Fatal("Deny() expected error for nil backend")
	}
}

func TestWindowsFirewallRejectsNilRunner(t *testing.T) {
	firewall := &WindowsFirewall{}

	if err := firewall.Allow(context.Background(), validWindowsFirewallResource()); err == nil {
		t.Fatal("Allow() expected error for nil runner")
	}

	if err := firewall.Deny(context.Background(), validWindowsFirewallResource()); err == nil {
		t.Fatal("Deny() expected error for nil runner")
	}
}

func TestWindowsFirewallScriptChecksOwnership(t *testing.T) {
	required := []string{
		"HNetCfg.FwPolicy2",
		"HNetCfg.FWRule",
		"$existing.Description -ne $description",
		"not owned by GitGate",
		"$policy.Rules.Remove($name)",
		"$rule.RemoteAddresses",
		"$rule.LocalPorts",
		"$rule.Protocol",
	}

	for _, expected := range required {
		if !strings.Contains(windowsFirewallScript, expected) {
			t.Errorf("PowerShell script does not contain %q", expected)
		}
	}
}
