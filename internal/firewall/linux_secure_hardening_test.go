package firewall

import (
	"context"
	"errors"
	"testing"
)

func TestValidateNFTablesSecureChainRules(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		wantErr bool
	}{
		{
			name: "empty GitGate chain",
			output: `chain input {
	type filter hook input priority filter; policy accept;
	comment "GitGate:chain:v1"
}
`,
		},
		{
			name: "GitGate dynamic and secure rules",
			output: `chain input {
	type filter hook input priority filter; policy drop;
	comment "GitGate:chain:v1"
	ip saddr 192.0.2.10 tcp dport 443 accept comment "GitGate:rule:abc" # handle 1
	ct state established,related accept comment "GitGate:secure:established" # handle 2
}
`,
		},
		{
			name: "unowned accept rule",
			output: `chain input {
	type filter hook input priority filter; policy accept;
	tcp dport 22 accept # handle 3
}
`,
			wantErr: true,
		},
		{
			name: "unowned drop rule",
			output: `chain input {
	type filter hook input priority filter; policy accept;
	ip saddr 192.0.2.10 drop # handle 4
}
`,
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateNFTablesSecureChainRules(test.output)
			if (err != nil) != test.wantErr {
				t.Fatalf(
					"validateNFTablesSecureChainRules() error = %v, wantErr %v",
					err,
					test.wantErr,
				)
			}
		})
	}
}

func TestApplyNFTablesSecurePolicyRejectsUnownedRules(t *testing.T) {
	runner := newMockSecureRunner()
	runner.outputs[secureCallKey(
		"nft", "list", "table", "inet", linuxNFTablesTable,
	)] = securePreparedNFTablesTable("accept")
	runner.outputs[secureCallKey(
		"nft", "-a", "list", "chain", "inet",
		linuxNFTablesTable, linuxNFTablesChain,
	)] = `chain input {
	type filter hook input priority filter; policy accept;
	tcp dport 22 accept # handle 99
}
`

	err := applyNFTablesSecurePolicy(
		context.Background(),
		linuxSecureCommonRules,
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unowned nftables rule")
	}

	for _, call := range runner.calls {
		if call.command == "nft" &&
			len(call.args) > 0 &&
			call.args[0] == "insert" {
			t.Fatal("Secure Mode modified nftables despite an unowned rule")
		}
	}
}

func TestApplyIPTablesSecurePolicyInstallsTerminalDropBeforePolicy(t *testing.T) {
	runner := newMockSecureRunner()

	for _, command := range []string{"iptables", "ip6tables"} {
		runner.errors[secureCallKey(
			command,
			"-C",
			"INPUT",
			"-m",
			"comment",
			"--comment",
			linuxSecureRulePrefix+"terminal",
			"-j",
			"DROP",
		)] = errors.New("rule not found")
	}

	err := applyIPTablesSecurePolicy(
		context.Background(),
		linuxSecureCommonRules,
		runner,
	)
	if err != nil {
		t.Fatalf("applyIPTablesSecurePolicy() error = %v", err)
	}

	for _, command := range []string{"iptables", "ip6tables"} {
		dropInsert := secureCallKey(
			command,
			"-I",
			"INPUT",
			"5",
			"-m",
			"comment",
			"--comment",
			linuxSecureRulePrefix+"terminal",
			"-j",
			"DROP",
		)

		dropIndex := -1
		policyIndex := -1

		for i, call := range runner.calls {
			key := secureCallKey(call.command, call.args...)
			if call.command != command {
				continue
			}

			if key == dropInsert {
				dropIndex = i
			}

			if key == secureCallKey(command, "-P", "INPUT", "DROP") {
				policyIndex = i
			}
		}

		if dropIndex == -1 {
			t.Errorf("%s terminal DROP rule was not inserted at position 5", command)
			continue
		}

		if policyIndex == -1 {
			t.Errorf("%s INPUT policy was not changed to DROP", command)
			continue
		}

		if dropIndex >= policyIndex {
			t.Errorf(
				"%s terminal DROP was installed after the default policy change",
				command,
			)
		}
	}
}

func TestApplyIPTablesSecurePolicyFailsWhenTerminalDropCannotBeAdded(t *testing.T) {
	runner := newMockSecureRunner()

	for _, command := range []string{"iptables", "ip6tables"} {
		runner.errors[secureCallKey(
			command,
			"-C",
			"INPUT",
			"-m",
			"comment",
			"--comment",
			linuxSecureRulePrefix+"terminal",
			"-j",
			"DROP",
		)] = errors.New("rule not found")
	}

	runner.errors[secureCallKey(
		"iptables",
		"-I",
		"INPUT",
		"5",
		"-m",
		"comment",
		"--comment",
		linuxSecureRulePrefix+"terminal",
		"-j",
		"DROP",
	)] = errors.New("permission denied")

	err := applyIPTablesSecurePolicy(
		context.Background(),
		linuxSecureCommonRules,
		runner,
	)
	if err == nil {
		t.Fatal("expected error when terminal DROP cannot be installed")
	}

	for _, call := range runner.calls {
		if call.command == "iptables" &&
			secureCallKey(call.command, call.args...) ==
				secureCallKey("iptables", "-P", "INPUT", "DROP") {
			t.Fatal("INPUT policy changed despite failure to install terminal DROP")
		}
	}
}
