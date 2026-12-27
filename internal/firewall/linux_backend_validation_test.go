package firewall

import (
	"context"
	"strings"
	"testing"
)

func TestNFTablesFirewallValidateAcceptsPreparedInfrastructure(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Validate(context.Background()); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestNFTablesFirewallValidateRejectsMissingInfrastructure(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	fw := newTestNFTablesBackendFirewall(t, runner)

	err := fw.Validate(context.Background())
	if err == nil {
		t.Fatal("Validate() error = nil, want error")
	}
}

func TestNFTablesFirewallValidateRejectsNilContext(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.Validate(nil); err == nil {
		t.Fatal("Validate(nil) error = nil, want error")
	}
}

func TestIPTablesFirewallValidateAcceptsPreparedInfrastructure(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	for _, command := range []string{"iptables", "ip6tables"} {
		runner.outputs[iptablesCallKey(command, "-V")] =
			"iptables v1.8.10 (legacy)"

		runner.outputs[iptablesCallKey(command, "-S")] =
			"-P INPUT ACCEPT\n" +
				"-N " + linuxIPTablesChain + "\n" +
				"-A INPUT -m comment --comment " +
				linuxIPTablesAnchor +
				" -j " +
				linuxIPTablesChain +
				"\n"
	}

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Validate(context.Background()); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestIPTablesFirewallValidateRejectsBackendMismatch(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	runner.outputs[iptablesCallKey("iptables", "-V")] =
		"iptables v1.8.10 (nf_tables)"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	err := fw.Validate(context.Background())
	if err == nil {
		t.Fatal("Validate() error = nil, want backend mismatch error")
	}

	if !strings.Contains(err.Error(), "uses") {
		t.Fatalf("Validate() error = %q, want backend mismatch", err)
	}
}

func TestIPTablesFirewallValidateAllowsMissingIPv6Command(t *testing.T) {
	runner := newMockIPTablesCommandRunner()
	runner.available["ip6tables"] = false

	runner.outputs[iptablesCallKey("iptables", "-V")] =
		"iptables v1.8.10 (legacy)"

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-P INPUT ACCEPT\n" +
			"-N " + linuxIPTablesChain + "\n" +
			"-A INPUT -m comment --comment " +
			linuxIPTablesAnchor +
			" -j " +
			linuxIPTablesChain +
			"\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	if err := fw.Validate(context.Background()); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestIPTablesFirewallValidateRejectsUnmarkedChainRule(t *testing.T) {
	runner := newMockIPTablesCommandRunner()

	runner.outputs[iptablesCallKey("iptables", "-V")] =
		"iptables v1.8.10 (legacy)"

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-P INPUT ACCEPT\n" +
			"-N " + linuxIPTablesChain + "\n" +
			"-A INPUT -m comment --comment " +
			linuxIPTablesAnchor +
			" -j " +
			linuxIPTablesChain +
			"\n" +
			"-A " + linuxIPTablesChain + " -j ACCEPT\n"

	fw := newTestIPTablesFirewall(
		t,
		LinuxFirewallIPTables,
		runner,
	)

	err := fw.Validate(context.Background())
	if err == nil {
		t.Fatal("Validate() error = nil, want ownership error")
	}

	if !strings.Contains(err.Error(), "ownership marker") {
		t.Fatalf("Validate() error = %q, want ownership error", err)
	}
}
