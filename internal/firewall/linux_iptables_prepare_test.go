package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type mockIPTablesPrepareRunner struct {
	available map[string]bool
	outputs   map[string]string
	errors    map[string]error
	calls     []iptablesCommandCall
}

func newMockIPTablesPrepareRunner() *mockIPTablesPrepareRunner {
	return &mockIPTablesPrepareRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
		},
		outputs: make(map[string]string),
		errors:  make(map[string]error),
	}
}

func (m *mockIPTablesPrepareRunner) LookPath(
	command string,
) (string, error) {
	if m.available[command] {
		return "/usr/sbin/" + command, nil
	}

	return "", errors.New("command not found")
}

func (m *mockIPTablesPrepareRunner) Run(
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

func prepareMockIPTablesPrepareRunner(
	runner *mockIPTablesPrepareRunner,
	manager LinuxFirewallManager,
) {
	version := ""

	switch manager {
	case LinuxFirewallIPTables:
		version = "iptables v1.8.10 (legacy)"
	case LinuxFirewallIPTablesNFT:
		version = "iptables v1.8.10 (nf_tables)"
	}

	runner.outputs[iptablesCallKey(
		"iptables",
		"-V",
	)] = version

	runner.outputs[iptablesCallKey(
		"ip6tables",
		"-V",
	)] = version
}

func TestPrepareIPTablesFirewallCreatesIPv4AndIPv6(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}

	for _, command := range []string{"iptables", "ip6tables"} {
		if !hasIPTablesPrepareCall(
			runner.calls,
			command,
			"-N",
			linuxIPTablesChain,
		) {
			t.Errorf("%s did not create GitGate chain", command)
		}

		if !hasIPTablesPrepareCall(
			runner.calls,
			command,
			"-A",
			"INPUT",
		) {
			t.Errorf("%s did not add INPUT anchor", command)
		}
	}
}

func TestPrepareIPTablesFirewallIsIdempotent(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTablesNFT,
	)

	state := "-N INPUT\n" +
		"-P INPUT ACCEPT\n" +
		"-N " + linuxIPTablesChain + "\n" +
		"-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain +
		"\n"

	runner.outputs[iptablesCallKey("iptables", "-S")] = state
	runner.outputs[iptablesCallKey("ip6tables", "-S")] = state

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) == 0 {
			continue
		}

		switch call.args[0] {
		case "-N", "-A", "-I", "-D", "-X":
			t.Fatalf(
				"preparation modified an already prepared firewall: %s %v",
				call.command,
				call.args,
			)
		}
	}
}

func TestPrepareIPTablesFirewallAcceptsQuotedAnchor(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTablesNFT,
	)

	state := "-P INPUT ACCEPT\n" +
		"-A INPUT -m comment --comment \"" +
		linuxIPTablesAnchor +
		"\" -j " +
		linuxIPTablesChain +
		"\n" +
		"-N " + linuxIPTablesChain + "\n"

	runner.outputs[iptablesCallKey("iptables", "-S")] = state
	runner.outputs[iptablesCallKey("ip6tables", "-S")] = state

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}

	for _, call := range runner.calls {
		if len(call.args) > 0 &&
			(call.args[0] == "-N" || call.args[0] == "-A") {
			t.Fatalf(
				"preparation modified an already prepared firewall: %s %v",
				call.command,
				call.args,
			)
		}
	}
}

func TestPrepareIPTablesFirewallRejectsExistingChainWithoutAnchor(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-N INPUT\n-N " + linuxIPTablesChain + "\n"

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for existing chain without anchor")
	}

	if hasIPTablesPrepareCall(
		runner.calls,
		"iptables",
		"-N",
		linuxIPTablesChain,
	) {
		t.Fatal("preparation attempted to adopt an existing chain")
	}
}

func TestPrepareIPTablesFirewallRejectsAnchorWithoutChain(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-N INPUT\n" +
			"-A INPUT -m comment --comment " +
			linuxIPTablesAnchor +
			" -j " +
			linuxIPTablesChain +
			"\n"

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for dangling anchor")
	}
}

func TestPrepareIPTablesFirewallRejectsDuplicateAnchors(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	anchor := "-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-N INPUT\n" +
			"-N " + linuxIPTablesChain + "\n" +
			anchor + "\n" +
			anchor + "\n"

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for duplicate anchors")
	}
}

func TestPrepareIPTablesFirewallRejectsUnownedChainRules(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	runner.outputs[iptablesCallKey("iptables", "-S")] =
		"-N INPUT\n" +
			"-N " + linuxIPTablesChain + "\n" +
			"-A INPUT -m comment --comment " +
			linuxIPTablesAnchor +
			" -j " +
			linuxIPTablesChain +
			"\n" +
			"-A " + linuxIPTablesChain +
			" -s 192.0.2.10 -j ACCEPT\n"

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unowned chain rule")
	}
}

func TestPrepareIPTablesFirewallAcceptsOwnedChainRules(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	rule := "-A " + linuxIPTablesChain +
		" -s 192.0.2.10 -p tcp -m tcp --dport 443" +
		" -m comment --comment " +
		linuxIPTablesRulePrefix +
		strings.Repeat("a", 64) +
		" -j ACCEPT"

	state := "-N INPUT\n" +
		"-N " + linuxIPTablesChain + "\n" +
		"-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain +
		"\n" +
		rule + "\n"

	runner.outputs[iptablesCallKey("iptables", "-S")] = state
	runner.outputs[iptablesCallKey("ip6tables", "-S")] = state

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}
}

func TestPrepareIPTablesFirewallAcceptsQuotedOwnedChainRule(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTablesNFT,
	)

	rule := "-A " + linuxIPTablesChain +
		" -s 192.0.2.10 -p tcp -m tcp --dport 443" +
		" -m comment --comment \"" +
		linuxIPTablesRulePrefix +
		strings.Repeat("b", 64) +
		"\" -j ACCEPT"

	state := "-N " + linuxIPTablesChain + "\n" +
		"-A INPUT -m comment --comment \"" +
		linuxIPTablesAnchor +
		"\" -j " +
		linuxIPTablesChain +
		"\n" +
		rule + "\n"

	runner.outputs[iptablesCallKey("iptables", "-S")] = state
	runner.outputs[iptablesCallKey("ip6tables", "-S")] = state

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}
}

func TestPrepareIPTablesFirewallRejectsBackendMismatch(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTablesNFT,
	)

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for backend mismatch")
	}
}

func TestPrepareIPTablesFirewallAllowsMissingIP6Tables(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)
	runner.available["ip6tables"] = false

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("prepareIPTablesFirewall() error = %v", err)
	}

	if hasIPTablesPrepareCall(
		runner.calls,
		"ip6tables",
		"-N",
		linuxIPTablesChain,
	) {
		t.Fatal("preparation used unavailable ip6tables")
	}
}

func TestPrepareIPTablesFirewallRejectsMissingIPTables(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	runner.available["iptables"] = false

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error when iptables is unavailable")
	}

	if len(runner.calls) != 0 {
		t.Fatalf("commands executed unexpectedly: %v", runner.calls)
	}
}

func TestPrepareIPTablesFirewallRollsBackChainWhenAnchorFails(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()
	prepareMockIPTablesPrepareRunner(
		runner,
		LinuxFirewallIPTables,
	)

	runner.errors[iptablesCallKey(
		"iptables",
		"-A",
		"INPUT",
		"-m",
		"comment",
		"--comment",
		linuxIPTablesAnchor,
		"-j",
		linuxIPTablesChain,
	)] = errors.New("permission denied")

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error when adding anchor fails")
	}

	if !hasIPTablesPrepareCall(
		runner.calls,
		"iptables",
		"-X",
		linuxIPTablesChain,
	) {
		t.Fatal("preparation did not roll back newly created chain")
	}
}

func TestPrepareIPTablesFirewallRejectsNilContext(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()

	err := prepareIPTablesFirewall(
		nil,
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestPrepareIPTablesFirewallRejectsNilRunner(t *testing.T) {
	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallIPTables,
		nil,
	)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestPrepareIPTablesFirewallRejectsUnsupportedManager(t *testing.T) {
	runner := newMockIPTablesPrepareRunner()

	err := prepareIPTablesFirewall(
		context.Background(),
		LinuxFirewallNFTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unsupported manager")
	}
}

func hasIPTablesPrepareCall(
	calls []iptablesCommandCall,
	command string,
	firstArg string,
	secondArg string,
) bool {
	for _, call := range calls {
		if call.command != command || len(call.args) < 2 {
			continue
		}

		if call.args[0] == firstArg &&
			call.args[1] == secondArg {
			return true
		}
	}

	return false
}
