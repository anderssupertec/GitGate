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
			"active implementations = %v, want nftables",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallIPTablesLegacy(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables": true,
			"nft":      true,
		},
		outputs: map[string]string{
			"iptables -V": "iptables v1.8.10 (legacy)",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallIPTables {
		t.Fatalf(
			"active implementations = %v, want iptables",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallIPTablesNFT(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables": true,
			"nft":      true,
		},
		outputs: map[string]string{
			"iptables -V": "iptables v1.8.10 (nf_tables)",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 1 ||
		result.Active[0] != LinuxFirewallIPTablesNFT {
		t.Fatalf(
			"active implementations = %v, want iptables-nft",
			result.Active,
		)
	}

	if err := result.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestDetectLinuxFirewallRejectsUnknownIPTablesBackend(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables": true,
		},
		outputs: map[string]string{
			"iptables -V": "iptables v1.8.10",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.ProbeErrors) != 1 {
		t.Fatalf(
			"ProbeErrors = %v, want one error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject unknown iptables backend")
	}
}

func TestDetectLinuxFirewallRejectsIPTablesProbeError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables": true,
		},
		errors: map[string]error{
			"iptables -V": errors.New("permission denied"),
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.ProbeErrors) != 1 {
		t.Fatalf(
			"ProbeErrors = %v, want one error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject incomplete detection")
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
			"ProbeErrors = %v, want one error",
			result.ProbeErrors,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject incomplete detection")
	}
}

func TestDetectLinuxFirewallNoActiveImplementation(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"nft": true,
		},
		outputs: map[string]string{
			"nft list ruleset": "",
		},
	}

	result, err := detectLinuxFirewall(context.Background(), runner)
	if err != nil {
		t.Fatalf("detectLinuxFirewall() error = %v", err)
	}

	if len(result.Active) != 0 {
		t.Fatalf(
			"active implementations = %v, want none",
			result.Active,
		)
	}

	if err := result.Validate(); err == nil {
		t.Fatal("Validate() must reject empty ruleset")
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

func TestParseIPTablesBackend(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		want    LinuxFirewallManager
		wantErr bool
	}{
		{
			name:   "legacy",
			output: "iptables v1.8.10 (legacy)",
			want:   LinuxFirewallIPTables,
		},
		{
			name:   "nf_tables",
			output: "iptables v1.8.10 (nf_tables)",
			want:   LinuxFirewallIPTablesNFT,
		},
		{
			name:    "unknown",
			output:  "iptables v1.8.10",
			wantErr: true,
		},
		{
			name:    "empty",
			output:  "",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseIPTablesBackend(test.output)

			if test.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}

			if err != nil {
				t.Fatalf("parseIPTablesBackend() error = %v", err)
			}

			if got != test.want {
				t.Fatalf(
					"parseIPTablesBackend() = %q, want %q",
					got,
					test.want,
				)
			}
		})
	}
}
