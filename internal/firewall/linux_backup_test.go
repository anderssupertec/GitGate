package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCaptureLinuxPolicyBackupNFTables(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		outputs: map[string]string{
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	backup, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		runner,
	)
	if err != nil {
		t.Fatalf("captureLinuxPolicyBackup() error = %v", err)
	}

	if err := backup.Validate(); err != nil {
		t.Fatalf("backup.Validate() error = %v", err)
	}
	if backup.Platform != "linux" {
		t.Fatalf("Platform = %q", backup.Platform)
	}
	if backup.Backend != string(LinuxFirewallNFTables) {
		t.Fatalf("Backend = %q", backup.Backend)
	}

	var state LinuxPolicyOriginalState
	if err := json.Unmarshal(backup.OriginalState, &state); err != nil {
		t.Fatalf("decode original state: %v", err)
	}
	if state.Manager != string(LinuxFirewallNFTables) {
		t.Fatalf("Manager = %q", state.Manager)
	}
	if state.NFTablesJSON != nftablesPolicyTestRuleset {
		t.Fatal("original nftables JSON was not preserved")
	}
	if state.IPTablesIPv4 != "" || state.IPTablesIPv6 != "" {
		t.Fatal("iptables state must be empty for nftables backend")
	}
}

func TestCaptureLinuxPolicyBackupIPTablesLegacy(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":       true,
			"ip6tables":      true,
			"iptables-save":  true,
			"ip6tables-save": true,
		},
		outputs: map[string]string{
			"iptables -V":                  "iptables v1.8.10 (legacy)",
			"ip6tables -V":                 "ip6tables v1.8.10 (legacy)",
			"iptables-save -c":             "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
			"ip6tables-save -c":            "*filter\n:INPUT DROP [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n",
			"iptables-save -c -t filter":   iptablesPolicyIPv4Fixture,
			"ip6tables-save -c -t filter": iptablesPolicyIPv6Fixture,
		},
	}

	backup, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallIPTables,
		nil,
		runner,
	)
	if err != nil {
		t.Fatalf("captureLinuxPolicyBackup() error = %v", err)
	}

	if err := backup.Validate(); err != nil {
		t.Fatalf("backup.Validate() error = %v", err)
	}
	if backup.Backend != string(LinuxFirewallIPTables) {
		t.Fatalf("Backend = %q", backup.Backend)
	}

	var state LinuxPolicyOriginalState
	if err := json.Unmarshal(backup.OriginalState, &state); err != nil {
		t.Fatalf("decode original state: %v", err)
	}

	if state.IPTablesIPv4 != runner.outputs["iptables-save -c"] {
		t.Fatal("full IPv4 ruleset was not preserved")
	}
	if state.IPTablesIPv6 != runner.outputs["ip6tables-save -c"] {
		t.Fatal("full IPv6 ruleset was not preserved")
	}
	if !strings.Contains(state.IPTablesIPv4, "*nat") {
		t.Fatal("full IPv4 backup does not contain the NAT table")
	}
	if !strings.Contains(state.IPTablesIPv6, "*nat") {
		t.Fatal("full IPv6 backup does not contain the NAT table")
	}
	if state.NFTablesJSON != "" {
		t.Fatal("nftables state must be empty for iptables-legacy")
	}
}

func TestCaptureLinuxPolicyBackupIPTablesNFTUsesNFTablesEngine(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
			"nft":       true,
		},
		outputs: map[string]string{
			"iptables -V":       "iptables v1.8.10 (nf_tables)",
			"ip6tables -V":      "ip6tables v1.8.10 (nf_tables)",
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	backup, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		nil,
		runner,
	)
	if err != nil {
		t.Fatalf("captureLinuxPolicyBackup() error = %v", err)
	}

	if backup.Backend != string(LinuxFirewallNFTables) {
		t.Fatalf("Backend = %q, want nftables engine", backup.Backend)
	}

	var state LinuxPolicyOriginalState
	if err := json.Unmarshal(backup.OriginalState, &state); err != nil {
		t.Fatalf("decode original state: %v", err)
	}
	if state.Manager != string(LinuxFirewallIPTablesNFT) {
		t.Fatalf("Manager = %q", state.Manager)
	}
	if state.NFTablesJSON != nftablesPolicyTestRuleset {
		t.Fatal("shared nftables ruleset was not preserved")
	}
}

func TestCaptureLinuxPolicyBackupRejectsIncompleteNFTablesPolicy(t *testing.T) {
	input := `{
		"nftables": [
			{"chain":{
				"family":"inet","table":"filter","name":"input",
				"type":"filter","hook":"input","prio":0,"policy":"accept"
			}},
			{"rule":{
				"family":"inet","table":"filter","chain":"input","handle":1,
				"expr":[{"unsupported":null}]
			}}
		]
	}`

	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		outputs: map[string]string{
			"nft -j list ruleset": input,
		},
	}

	_, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		runner,
	)
	if !errors.Is(err, ErrIncompletePolicySnapshot) {
		t.Fatalf("error = %v, want ErrIncompletePolicySnapshot", err)
	}
}

func TestCaptureLinuxPolicyBackupRejectsIPTablesNFTMismatch(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
			"nft":       true,
		},
		outputs: map[string]string{
			"iptables -V":  "iptables v1.8.10 (nf_tables)",
			"ip6tables -V": "ip6tables v1.8.10 (legacy)",
		},
	}

	_, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		nil,
		runner,
	)
	if err == nil {
		t.Fatal("expected frontend mismatch error")
	}
}

func TestCaptureLinuxPolicyBackupRejectsUnsupportedManager(t *testing.T) {
	_, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallManager("unknown"),
		nil,
		&mockLinuxCommandRunner{},
	)
	if err == nil {
		t.Fatal("expected unsupported manager error")
	}
}

func TestCaptureLinuxPolicyBackupRejectsNilInputs(t *testing.T) {
	if _, err := captureLinuxPolicyBackup(
		nil,
		LinuxFirewallNFTables,
		nil,
		&mockLinuxCommandRunner{},
	); err == nil {
		t.Fatal("expected nil context error")
	}

	if _, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		nil,
	); err == nil {
		t.Fatal("expected nil runner error")
	}
}

func TestCaptureLinuxPolicyBackupPropagatesCommandError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		errors: map[string]error{
			"nft -j list ruleset": errors.New("permission denied"),
		},
	}

	_, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		runner,
	)
	if err == nil {
		t.Fatal("expected command error")
	}
}

func TestCaptureLinuxPolicyBackupRejectsInvalidNFTablesJSON(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		outputs: map[string]string{
			"nft -j list ruleset": `{"nftables":[`,
		},
	}

	_, err := captureLinuxPolicyBackup(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
		runner,
	)
	if err == nil {
		t.Fatal("expected invalid JSON error")
	}
}