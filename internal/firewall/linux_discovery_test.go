package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type mockLinuxCommandRunner struct {
	available map[string]bool
	outputs   map[string]string
	errors    map[string]error
}

func (m *mockLinuxCommandRunner) LookPath(name string) (string, error) {
	if m.available[name] {
		return "/usr/bin/" + name, nil
	}

	return "", errors.New("command not found")
}

func (m *mockLinuxCommandRunner) Run(
	_ context.Context,
	name string,
	args ...string,
) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")

	if err := m.errors[key]; err != nil {
		return []byte(m.outputs[key]), err
	}

	return []byte(m.outputs[key]), nil
}

func TestDetectLinuxFirewallUFW(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw": true,
		},
		outputs: map[string]string{
			"ufw status": "Status: active\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallUFW {
		t.Fatalf("active managers = %v, want UFW", result.Active)
	}

	if result.Ambiguous {
		t.Fatal("UFW detection must not be ambiguous")
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallFirewalld(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"firewall-cmd": true,
		},
		outputs: map[string]string{
			"firewall-cmd --state": "running\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallFirewalld {
		t.Fatalf(
			"active managers = %v, want firewalld",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallNativeNFTables(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"nft": true,
		},
		outputs: map[string]string{
			"nft list ruleset": "table inet filter {}\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallNFTables {
		t.Fatalf(
			"active managers = %v, want nftables",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallDoesNotDuplicateNFTablesBackend(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw": true,
			"nft": true,
		},
		outputs: map[string]string{
			"ufw status":       "Status: active\n",
			"nft list ruleset": "table inet filter {}\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallUFW {
		t.Fatalf(
			"active managers = %v, want only UFW",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallRejectsMultipleManagers(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw":          true,
			"firewall-cmd": true,
		},
		outputs: map[string]string{
			"ufw status":           "Status: active\n",
			"firewall-cmd --state": "running\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if !result.Ambiguous {
		t.Fatal("expected ambiguous firewall configuration")
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() expected an error")
	}
}

func TestDetectLinuxFirewallNoActiveManager(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw": true,
		},
		outputs: map[string]string{
			"ufw status": "Status: inactive\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 0 {
		t.Fatalf("active managers = %v, want none", result.Active)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() expected an error")
	}
}

func TestDetectLinuxFirewallRejectsUFWProbeError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw": true,
		},
		errors: map[string]error{
			"ufw status": errors.New("permission denied"),
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.ProbeErrors) != 1 {
		t.Fatalf(
			"ProbeErrors = %v, want one probe error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject an incomplete detection")
	}
}

func TestDetectLinuxFirewallRejectsUnrecognizedUFWResponse(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"ufw": true,
		},
		outputs: map[string]string{
			"ufw status": "unexpected response\n",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.ProbeErrors) != 1 {
		t.Fatalf(
			"ProbeErrors = %v, want one probe error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject an unrecognized response")
	}
}

func TestDetectLinuxFirewallRejectsNFTablesProbeError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"nft": true,
		},
		errors: map[string]error{
			"nft list ruleset": errors.New("operation not permitted"),
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.ProbeErrors) != 1 {
		t.Fatalf(
			"ProbeErrors = %v, want one probe error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject an incomplete detection")
	}
}

func TestDetectLinuxFirewallRejectsNilContext(t *testing.T) {
	_, err := detectLinuxFirewall(nil, &mockLinuxCommandRunner{})
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestDetectLinuxFirewallRejectsNilRunner(t *testing.T) {
	_, err := detectLinuxFirewall(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}
