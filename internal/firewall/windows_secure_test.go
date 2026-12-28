package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type mockWindowsSecureRunner struct {
	calls int
	ports []WindowsPermanentAllowedPort
	err   error
}

func (m *mockWindowsSecureRunner) Run(
	_ context.Context,
	ports []WindowsPermanentAllowedPort,
) error {
	m.calls++
	m.ports = append([]WindowsPermanentAllowedPort(nil), ports...)
	return m.err
}

type mockWindowsSecureAuditRunner struct {
	audit WindowsFirewallPolicyAudit
	err   error
	calls int
}

func (m *mockWindowsSecureAuditRunner) Run(
	_ context.Context,
) ([]byte, error) {
	m.calls++

	if m.err != nil {
		return nil, m.err
	}

	return []byte(windowsSecureAuditJSON(m.audit)), nil
}

func windowsSecureAuditJSON(audit WindowsFirewallPolicyAudit) string {
	data, _ := jsonMarshalWindowsSecureAudit(audit)
	return string(data)
}

func jsonMarshalWindowsSecureAudit(
	audit WindowsFirewallPolicyAudit,
) ([]byte, error) {
	return json.Marshal(audit)
}

func validWindowsSecureAudit() WindowsFirewallPolicyAudit {
	return WindowsFirewallPolicyAudit{
		Profiles: []WindowsFirewallProfileAudit{
			{
				Name:                    "Domain",
				Enabled:                 true,
				DefaultInboundAction:    "Block",
				AllowInboundRules:       "True",
				AllowLocalFirewallRules: "True",
			},
			{
				Name:                    "Private",
				Enabled:                 true,
				DefaultInboundAction:    "Block",
				AllowInboundRules:       "True",
				AllowLocalFirewallRules: "True",
			},
			{
				Name:                    "Public",
				Enabled:                 true,
				DefaultInboundAction:    "Block",
				AllowInboundRules:       "True",
				AllowLocalFirewallRules: "True",
			},
		},
	}
}

func TestMakeWindowsSecureRules(t *testing.T) {
	ports := []WindowsPermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
		{Protocol: domain.ProtocolUDP, Port: 5353},
	}

	rules, err := makeWindowsSecureRules(ports)
	if err != nil {
		t.Fatalf("makeWindowsSecureRules() error = %v", err)
	}

	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}

	if rules[0].Protocol != 6 || rules[0].LocalPort != 443 {
		t.Errorf("unexpected TCP rule: %+v", rules[0])
	}

	if rules[1].Protocol != 17 || rules[1].LocalPort != 5353 {
		t.Errorf("unexpected UDP rule: %+v", rules[1])
	}
}

func TestMakeWindowsSecureRulesRejectsInvalidPorts(t *testing.T) {
	tests := []struct {
		name  string
		ports []WindowsPermanentAllowedPort
	}{
		{
			name: "zero port",
			ports: []WindowsPermanentAllowedPort{
				{Protocol: domain.ProtocolTCP, Port: 0},
			},
		},
		{
			name: "unsupported protocol",
			ports: []WindowsPermanentAllowedPort{
				{Protocol: "icmp", Port: 443},
			},
		},
		{
			name: "duplicate port",
			ports: []WindowsPermanentAllowedPort{
				{Protocol: domain.ProtocolTCP, Port: 443},
				{Protocol: domain.ProtocolTCP, Port: 443},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := makeWindowsSecureRules(test.ports); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestValidateWindowsSecurePreconditions(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*WindowsFirewallPolicyAudit)
	}{
		{
			name: "Group Policy Allow rule",
			mutate: func(a *WindowsFirewallPolicyAudit) {
				a.AllowRules = append(a.AllowRules, WindowsFirewallAllowRuleAudit{
					Name:                  "GPO-Allow",
					DisplayName:           "GPO inbound rule",
					PolicyStoreSourceType: "GroupPolicy",
				})
			},
		},
		{
			name: "local rules disabled",
			mutate: func(a *WindowsFirewallPolicyAudit) {
				a.Profiles[0].AllowLocalFirewallRules = "False"
			},
		},
		{
			name: "inbound rules disabled",
			mutate: func(a *WindowsFirewallPolicyAudit) {
				a.Profiles[0].AllowInboundRules = "False"
			},
		},
		{
			name: "unsupported policy source",
			mutate: func(a *WindowsFirewallPolicyAudit) {
				a.AllowRules = append(a.AllowRules, WindowsFirewallAllowRuleAudit{
					Name:                  "Unknown",
					DisplayName:           "Unknown rule",
					PolicyStoreSourceType: "Unknown",
				})
			},
		},
		{
			name: "unsupported policy store",
			mutate: func(a *WindowsFirewallPolicyAudit) {
				a.AllowRules = append(a.AllowRules, WindowsFirewallAllowRuleAudit{
					Name:                  "LocalRule",
					DisplayName:           "Local rule",
					PolicyStoreSourceType: "Local",
					PolicyStoreSource:     "CustomStore",
				})
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			audit := validWindowsSecureAudit()
			test.mutate(&audit)

			if err := validateWindowsSecurePreconditions(audit); err == nil {
				t.Fatal("expected precondition error")
			}
		})
	}
}

func TestValidateWindowsSecurePreconditionsAcceptsLocalRules(t *testing.T) {
	audit := validWindowsSecureAudit()
	audit.AllowRules = []WindowsFirewallAllowRuleAudit{
		{
			Name:                  "ExistingRule",
			DisplayName:           "Existing local rule",
			PolicyStoreSourceType: "Local",
			PolicyStoreSource:     "PersistentStore",
		},
	}

	if err := validateWindowsSecurePreconditions(audit); err != nil {
		t.Fatalf("validateWindowsSecurePreconditions() error = %v", err)
	}
}

func TestValidateWindowsSecureResult(t *testing.T) {
	audit := validWindowsSecureAudit()
	audit.AllowRules = []WindowsFirewallAllowRuleAudit{
		{
			Name:                  "GitGate-Secure-Permanent-TCP-443",
			DisplayName:           "GitGate HTTPS",
			PolicyStoreSourceType: "Local",
			PolicyStoreSource:     "PersistentStore",
		},
		{
			Name:                  "GitGate-123456",
			DisplayName:           "GitGate dynamic rule",
			PolicyStoreSourceType: "Local",
			PolicyStoreSource:     "PersistentStore",
		},
	}

	if err := validateWindowsSecureResult(audit); err != nil {
		t.Fatalf("validateWindowsSecureResult() error = %v", err)
	}
}

func TestValidateWindowsSecureResultRejectsNonGitGateRule(t *testing.T) {
	audit := validWindowsSecureAudit()
	audit.AllowRules = []WindowsFirewallAllowRuleAudit{
		{
			Name:                  "AdministratorRule",
			DisplayName:           "Administrator inbound rule",
			PolicyStoreSourceType: "Local",
		},
	}

	if err := validateWindowsSecureResult(audit); err == nil {
		t.Fatal("expected error for remaining non-GitGate Allow rule")
	}
}

func TestValidateWindowsSecureResultRejectsDisabledProfile(t *testing.T) {
	audit := validWindowsSecureAudit()
	audit.Profiles[0].Enabled = false

	if err := validateWindowsSecureResult(audit); err == nil {
		t.Fatal("expected error for disabled profile")
	}
}

func TestApplyWindowsSecureFirewall(t *testing.T) {
	audit := validWindowsSecureAudit()

	runner := &mockWindowsSecureRunner{}
	auditRunner := &mockWindowsSecureAuditRunner{audit: audit}

	ports := []WindowsPermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
	}

	err := applyWindowsSecureFirewall(
		context.Background(),
		ports,
		runner,
		auditRunner,
	)
	if err != nil {
		t.Fatalf("applyWindowsSecureFirewall() error = %v", err)
	}

	if runner.calls != 1 {
		t.Errorf("apply runner calls = %d, want 1", runner.calls)
	}

	if auditRunner.calls != 2 {
		t.Errorf("audit runner calls = %d, want 2", auditRunner.calls)
	}
}

func TestApplyWindowsSecureFirewallRejectsGPOBeforeApplying(t *testing.T) {
	audit := validWindowsSecureAudit()
	audit.AllowRules = []WindowsFirewallAllowRuleAudit{
		{
			Name:                  "GPO-Allow",
			DisplayName:           "GPO inbound rule",
			PolicyStoreSourceType: "GroupPolicy",
		},
	}

	runner := &mockWindowsSecureRunner{}
	auditRunner := &mockWindowsSecureAuditRunner{audit: audit}

	err := applyWindowsSecureFirewall(
		context.Background(),
		nil,
		runner,
		auditRunner,
	)
	if err == nil {
		t.Fatal("expected Group Policy precondition error")
	}

	if runner.calls != 0 {
		t.Errorf("apply runner calls = %d, want 0", runner.calls)
	}
}

func TestApplyWindowsSecureFirewallReturnsApplyError(t *testing.T) {
	expected := errors.New("simulated apply failure")
	audit := validWindowsSecureAudit()

	runner := &mockWindowsSecureRunner{err: expected}
	auditRunner := &mockWindowsSecureAuditRunner{audit: audit}

	err := applyWindowsSecureFirewall(
		context.Background(),
		nil,
		runner,
		auditRunner,
	)
	if !errors.Is(err, expected) {
		t.Fatalf("error = %v, want %v", err, expected)
	}

	if auditRunner.calls != 1 {
		t.Errorf("audit calls = %d, want 1", auditRunner.calls)
	}
}

func TestWindowsSecureApplyScriptContainsRequiredOperations(t *testing.T) {
	required := []string{
		"Get-NetFirewallProfile -PolicyStore ActiveStore",
		"Get-NetFirewallRule -PolicyStore ActiveStore",
		"Group Policy inbound Allow rule",
		"Set-NetFirewallRule",
		"Set-NetFirewallProfile",
		"-DefaultInboundAction Block",
		"New-NetFirewallRule",
		"Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound",
		"Non-GitGate inbound Allow rules remain active",
	}

	for _, expected := range required {
		if !strings.Contains(windowsSecureApplyScript, expected) {
			t.Errorf("apply script does not contain %q", expected)
		}
	}
}
