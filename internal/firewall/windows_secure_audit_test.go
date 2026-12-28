package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type mockWindowsFirewallAuditRunner struct {
	output []byte
	err    error
	calls  int
}

func (m *mockWindowsFirewallAuditRunner) Run(
	_ context.Context,
) ([]byte, error) {
	m.calls++
	return m.output, m.err
}

func validWindowsFirewallPolicyAuditJSON() []byte {
	return []byte(`{
		"profiles": [
			{
				"name": "Domain",
				"enabled": true,
				"default_inbound_action": "Block",
				"allow_inbound_rules": "True",
				"allow_local_firewall_rules": "True",
				"policy_store_source_type": "Local"
			},
			{
				"name": "Private",
				"enabled": true,
				"default_inbound_action": "Block",
				"allow_inbound_rules": "True",
				"allow_local_firewall_rules": "True",
				"policy_store_source_type": "Local"
			},
			{
				"name": "Public",
				"enabled": true,
				"default_inbound_action": "Block",
				"allow_inbound_rules": "True",
				"allow_local_firewall_rules": "True",
				"policy_store_source_type": "Local"
			}
		],
		"allow_rules": [
			{
				"name": "ExampleLocalRule",
				"display_name": "Example local rule",
				"description": "Example local rule description",
				"policy_store_source_type": "Local",
				"policy_store_source": "PersistentStore",
				"protocols": ["TCP", "UDP"],
				"local_ports": ["443", "5353"],
				"remote_ports": ["Any"]
			},
			{
				"name": "ExampleGPOAllowRule",
				"display_name": "Example GPO rule",
				"description": "Example GPO rule description",
				"policy_store_source_type": "GroupPolicy",
				"policy_store_source": "example.local\\Firewall Policy",
				"protocols": ["ICMPv4"],
				"local_ports": ["Any"],
				"remote_ports": ["Any"]
			}
		]
	}`)
}

func TestWindowsFirewallPolicyAuditorAudit(t *testing.T) {
	runner := &mockWindowsFirewallAuditRunner{
		output: validWindowsFirewallPolicyAuditJSON(),
	}
	auditor := &WindowsFirewallPolicyAuditor{runner: runner}

	audit, err := auditor.Audit(context.Background())
	if err != nil {
		t.Fatalf("Audit() error = %v", err)
	}

	if runner.calls != 1 {
		t.Fatalf("runner calls = %d, want 1", runner.calls)
	}

	if len(audit.Profiles) != 3 {
		t.Fatalf("profiles = %d, want 3", len(audit.Profiles))
	}

	if len(audit.AllowRules) != 2 {
		t.Fatalf("allow rules = %d, want 2", len(audit.AllowRules))
	}

	rule := audit.AllowRules[0]

	if rule.Description != "Example local rule description" {
		t.Errorf("rule description = %q", rule.Description)
	}

	if len(rule.Protocols) != 2 ||
		rule.Protocols[0] != "TCP" ||
		rule.Protocols[1] != "UDP" {
		t.Errorf("rule protocols = %v, want [TCP UDP]", rule.Protocols)
	}

	if len(rule.LocalPorts) != 2 ||
		rule.LocalPorts[0] != "443" ||
		rule.LocalPorts[1] != "5353" {
		t.Errorf("rule local ports = %v, want [443 5353]", rule.LocalPorts)
	}

	if len(rule.RemotePorts) != 1 || rule.RemotePorts[0] != "Any" {
		t.Errorf("rule remote ports = %v, want [Any]", rule.RemotePorts)
	}
}

func TestWindowsFirewallPolicyAuditFindsGroupPolicyAllowRules(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	rules := audit.GroupPolicyAllowRules()
	if len(rules) != 1 {
		t.Fatalf("GroupPolicyAllowRules() = %d, want 1", len(rules))
	}

	if rules[0].Name != "ExampleGPOAllowRule" {
		t.Errorf(
			"rule name = %q, want %q",
			rules[0].Name,
			"ExampleGPOAllowRule",
		)
	}
}

func TestWindowsFirewallPolicyAuditFindsProfilesRejectingLocalRules(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.Profiles[1].AllowLocalFirewallRules = "False"

	profiles := audit.ProfilesRejectLocalRules()
	if len(profiles) != 1 || profiles[0] != "Private" {
		t.Fatalf("ProfilesRejectLocalRules() = %v, want [Private]", profiles)
	}
}

func TestWindowsFirewallPolicyAuditFindsProfilesRejectingInboundRules(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.Profiles[2].AllowInboundRules = "False"

	profiles := audit.ProfilesRejectInboundRules()
	if len(profiles) != 1 || profiles[0] != "Public" {
		t.Fatalf("ProfilesRejectInboundRules() = %v, want [Public]", profiles)
	}
}

func TestWindowsFirewallPolicyAuditRejectsIncompleteProfiles(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.Profiles = audit.Profiles[:2]

	if err := audit.Validate(); err == nil {
		t.Fatal("Validate() expected error for missing profile")
	}
}

func TestWindowsFirewallPolicyAuditRejectsDuplicateProfiles(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.Profiles[1].Name = "Domain"

	if err := audit.Validate(); err == nil {
		t.Fatal("Validate() expected error for duplicate profile")
	}
}

func TestWindowsFirewallPolicyAuditRejectsAllowRuleWithoutSource(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.AllowRules[0].PolicyStoreSourceType = ""

	if err := audit.Validate(); err == nil {
		t.Fatal("Validate() expected error for missing policy source")
	}
}

func TestWindowsFirewallPolicyAuditRejectsProfileWithoutInboundRulesSetting(t *testing.T) {
	var audit WindowsFirewallPolicyAudit

	if err := json.Unmarshal(validWindowsFirewallPolicyAuditJSON(), &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}

	audit.Profiles[0].AllowInboundRules = ""

	if err := audit.Validate(); err == nil {
		t.Fatal("Validate() expected error for missing inbound rules setting")
	}
}

func TestWindowsFirewallPolicyAuditorReturnsRunnerError(t *testing.T) {
	expected := errors.New("simulated PowerShell error")
	auditor := &WindowsFirewallPolicyAuditor{
		runner: &mockWindowsFirewallAuditRunner{err: expected},
	}

	_, err := auditor.Audit(context.Background())
	if !errors.Is(err, expected) {
		t.Errorf("Audit() error = %v, want wrapped error %v", err, expected)
	}
}

func TestWindowsFirewallPolicyAuditorRejectsInvalidJSON(t *testing.T) {
	auditor := &WindowsFirewallPolicyAuditor{
		runner: &mockWindowsFirewallAuditRunner{
			output: []byte("not-json"),
		},
	}

	_, err := auditor.Audit(context.Background())
	if err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("Audit() error = %v, want JSON decode error", err)
	}
}

func TestWindowsFirewallPolicyAuditorRejectsNilBackend(t *testing.T) {
	var auditor *WindowsFirewallPolicyAuditor

	if _, err := auditor.Audit(context.Background()); err == nil {
		t.Fatal("Audit() expected error for nil auditor")
	}
}

func TestWindowsFirewallAuditScriptUsesActiveStore(t *testing.T) {
	required := []string{
		"Import-Module NetSecurity",
		"Get-NetFirewallProfile -PolicyStore ActiveStore",
		"Get-NetFirewallRule",
		"-PolicyStore ActiveStore",
		"-Direction Inbound",
		"-Enabled True",
		"-Action Allow",
		"Get-NetFirewallPortFilter",
		"LocalPort",
		"RemotePort",
		"Protocol",
		"AllowInboundRules",
		"AllowLocalFirewallRules",
		"PolicyStoreSourceType",
		"PolicyStoreSource",
		"Description",
		"ConvertTo-Json",
	}

	for _, expected := range required {
		if !strings.Contains(windowsFirewallAuditScript, expected) {
			t.Errorf("audit script does not contain %q", expected)
		}
	}
}
