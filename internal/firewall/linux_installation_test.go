package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type linuxInstallationCommandCall struct {
	command string
	args    []string
}

type mockLinuxInstallationRunner struct {
	available      map[string]bool
	outputs        map[string]string
	errors         map[string]error
	preparedIP     map[string]bool
	nftTableExists bool
	calls          []linuxInstallationCommandCall
}

func newMockLinuxInstallationRunner() *mockLinuxInstallationRunner {
	return &mockLinuxInstallationRunner{
		available: map[string]bool{
			"iptables":  false,
			"ip6tables": false,
			"nft":       false,
		},
		outputs:    make(map[string]string),
		errors:     make(map[string]error),
		preparedIP: make(map[string]bool),
	}
}

func linuxInstallationCallKey(
	command string,
	args ...string,
) string {
	return command + " " + strings.Join(args, " ")
}

func (m *mockLinuxInstallationRunner) LookPath(
	command string,
) (string, error) {
	if m.available[command] {
		return "/usr/sbin/" + command, nil
	}

	return "", errors.New("command not found")
}

func (m *mockLinuxInstallationRunner) Run(
	_ context.Context,
	command string,
	args ...string,
) (string, error) {
	copiedArgs := append([]string(nil), args...)

	m.calls = append(m.calls, linuxInstallationCommandCall{
		command: command,
		args:    copiedArgs,
	})

	key := linuxInstallationCallKey(command, args...)

	if err := m.errors[key]; err != nil {
		return m.outputs[key], err
	}

	if command == "nft" {
		switch key {
		case "nft list tables":
			if m.nftTableExists {
				return "table inet filter\ntable inet gitgate\n", nil
			}

		case "nft list table inet gitgate":
			if m.nftTableExists {
				return preparedNFTablesTable(), nil
			}

		case "nft add table inet gitgate { comment \"" +
			linuxNFTablesTableMarker + "\" ; }":
			m.nftTableExists = true
		}

		return m.outputs[key], nil
	}

	if command == "iptables" || command == "ip6tables" {
		switch {
		case len(args) == 1 && args[0] == "-S":
			if m.preparedIP[command] {
				return preparedIPTablesInstallationState(), nil
			}

		case len(args) == 2 && args[0] == "-V":
			return m.outputs[key], nil

		case len(args) >= 2 &&
			args[0] == "-A" &&
			args[1] == "INPUT":
			m.preparedIP[command] = true
		}
	}

	return m.outputs[key], nil
}

func preparedIPTablesInstallationState() string {
	return "-N INPUT\n" +
		"-N " + linuxIPTablesChain + "\n" +
		"-A INPUT -m comment --comment " +
		linuxIPTablesAnchor +
		" -j " +
		linuxIPTablesChain +
		"\n"
}

func hasLinuxInstallationMutation(
	calls []linuxInstallationCommandCall,
) bool {
	for _, call := range calls {
		if call.command == "nft" &&
			len(call.args) > 0 &&
			(call.args[0] == "add" || call.args[0] == "delete") {
			return true
		}

		if (call.command == "iptables" ||
			call.command == "ip6tables") &&
			len(call.args) > 0 {
			switch call.args[0] {
			case "-N", "-A", "-I", "-D", "-X":
				return true
			}
		}
	}

	return false
}

func TestPrepareDetectedLinuxFirewallNativeNFTables(t *testing.T) {
	runner := newMockLinuxInstallationRunner()

	runner.available["nft"] = true
	runner.outputs["nft list ruleset"] = "table inet filter {\n}\n"

	manager, err := prepareDetectedLinuxFirewall(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf(
			"prepareDetectedLinuxFirewall() error = %v",
			err,
		)
	}

	if manager != LinuxFirewallNFTables {
		t.Fatalf(
			"manager = %q, want %q",
			manager,
			LinuxFirewallNFTables,
		)
	}

	if !runner.nftTableExists {
		t.Fatal("GitGate nftables table was not created")
	}

	calls := make([]nftablesCommandCall, 0, len(runner.calls))
	for _, call := range runner.calls {
		calls = append(calls, nftablesCommandCall{
			command: call.command,
			args:    call.args,
		})
	}

	if !hasNFTablesCall(
		calls,
		"add",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"type",
		"filter",
		"hook",
		"input",
		"priority",
		"filter",
		";",
		"policy",
		"accept",
		";",
		"comment",
		`"`+linuxNFTablesChainMarker+`"`,
		";",
		"}",
	) {
		t.Fatal("GitGate nftables input chain was not created")
	}
}

func TestPrepareDetectedLinuxFirewallIPTables(t *testing.T) {
	tests := []struct {
		name         string
		manager      LinuxFirewallManager
		version      string
		wantNFT      bool
		wantIPTables bool
	}{
		{
			name:         "legacy",
			manager:      LinuxFirewallIPTables,
			version:      "iptables v1.8.10 (legacy)",
			wantIPTables: true,
		},
		{
			name:    "nf_tables",
			manager: LinuxFirewallIPTablesNFT,
			version: "iptables v1.8.10 (nf_tables)",
			wantNFT: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := newMockLinuxInstallationRunner()

			runner.available["iptables"] = true
			runner.available["ip6tables"] = true
			runner.available["nft"] = true

			runner.outputs["iptables -V"] = test.version
			runner.outputs["ip6tables -V"] = test.version

			manager, err := prepareDetectedLinuxFirewall(
				context.Background(),
				runner,
			)
			if err != nil {
				t.Fatalf(
					"prepareDetectedLinuxFirewall() error = %v",
					err,
				)
			}

			if manager != test.manager {
				t.Fatalf(
					"manager = %q, want %q",
					manager,
					test.manager,
				)
			}

			if test.wantNFT && !runner.nftTableExists {
				t.Fatal("GitGate nftables table was not created")
			}

			if test.wantIPTables {
				for _, command := range []string{
					"iptables",
					"ip6tables",
				} {
					if !runner.preparedIP[command] {
						t.Errorf(
							"%s GitGate infrastructure was not prepared",
							command,
						)
					}
				}
			}

			if test.wantNFT {
				for _, command := range []string{
					"iptables",
					"ip6tables",
				} {
					if runner.preparedIP[command] {
						t.Errorf(
							"%s was unexpectedly used to prepare iptables-nft",
							command,
						)
					}
				}

				calls := make([]nftablesCommandCall, 0, len(runner.calls))
				for _, call := range runner.calls {
					calls = append(calls, nftablesCommandCall{
						command: call.command,
						args:    call.args,
					})
				}

				if !hasNFTablesCall(
					calls,
					"add",
					"chain",
					"inet",
					linuxNFTablesTable,
					linuxNFTablesChain,
					"{",
					"type",
					"filter",
					"hook",
					"input",
					"priority",
					"filter",
					";",
					"policy",
					"accept",
					";",
					"comment",
					`"`+linuxNFTablesChainMarker+`"`,
					";",
					"}",
				) {
					t.Fatal(
						"iptables-nft GitGate input chain was not created through nft",
					)
				}
			}
		})
	}
}

func TestPrepareDetectedLinuxFirewallRejectsEmptyRuleset(t *testing.T) {
	runner := newMockLinuxInstallationRunner()

	runner.available["nft"] = true
	runner.outputs["nft list ruleset"] = ""

	_, err := prepareDetectedLinuxFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error when no active firewall is detected")
	}

	if hasLinuxInstallationMutation(runner.calls) {
		t.Fatal("installation modified firewall after unsuccessful detection")
	}
}

func TestPrepareDetectedLinuxFirewallRejectsUnknownIPTablesBackend(t *testing.T) {
	runner := newMockLinuxInstallationRunner()

	runner.available["iptables"] = true
	runner.available["nft"] = true
	runner.outputs["iptables -V"] = "iptables v1.8.10"

	_, err := prepareDetectedLinuxFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unknown iptables backend")
	}

	if hasLinuxInstallationMutation(runner.calls) {
		t.Fatal("installation modified firewall after unsuccessful detection")
	}
}

func TestPrepareDetectedLinuxFirewallRejectsPreparationFailure(t *testing.T) {
	runner := newMockLinuxInstallationRunner()

	runner.available["nft"] = true
	runner.outputs["nft list ruleset"] = "table inet filter {\n}\n"
	runner.errors["nft add table inet gitgate { comment \""+
		linuxNFTablesTableMarker+"\" ; }"] = errors.New("permission denied")

	_, err := prepareDetectedLinuxFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error when firewall preparation fails")
	}
}

func TestPrepareDetectedLinuxFirewallRejectsNilContext(t *testing.T) {
	runner := newMockLinuxInstallationRunner()

	_, err := prepareDetectedLinuxFirewall(nil, runner)
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestPrepareDetectedLinuxFirewallRejectsNilRunner(t *testing.T) {
	_, err := prepareDetectedLinuxFirewall(
		context.Background(),
		nil,
	)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}
