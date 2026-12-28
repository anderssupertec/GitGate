package firewall

import (
	"context"
	"errors"
	"testing"
)

func TestCollectLinuxPolicySnapshotIPTablesLegacy(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":       true,
			"ip6tables":      true,
			"iptables-save":  true,
			"ip6tables-save": true,
		},
		outputs: map[string]string{
			"iptables -V":                 "iptables v1.8.10 (legacy)",
			"ip6tables -V":                "ip6tables v1.8.10 (legacy)",
			"iptables-save -c -t filter":  iptablesPolicyIPv4Fixture,
			"ip6tables-save -c -t filter": iptablesPolicyIPv6Fixture,
		},
	}

	snapshot, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("collectLinuxPolicySnapshot() error = %v", err)
	}

	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false")
	}
	if snapshot.Backend != string(LinuxFirewallIPTables) {
		t.Fatalf("Backend = %q", snapshot.Backend)
	}
	if len(snapshot.Profiles) != 2 {
		t.Fatalf("Profiles count = %d, want 2", len(snapshot.Profiles))
	}

	if _, exists := runner.outputs["nft -j list ruleset"]; exists {
		t.Fatal("legacy collector unexpectedly invoked nft")
	}
}

func TestCollectLinuxPolicySnapshotIPTablesNFTUsesNFTables(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
			"nft":       true,
			// Deliberately unavailable: iptables-save must not be used.
		},
		outputs: map[string]string{
			"iptables -V":         "iptables v1.8.10 (nf_tables)",
			"ip6tables -V":        "ip6tables v1.8.10 (nf_tables)",
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	snapshot, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err != nil {
		t.Fatalf("collectLinuxPolicySnapshot() error = %v", err)
	}

	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false")
	}
	if snapshot.Backend != string(LinuxFirewallNFTables) {
		t.Fatalf(
			"Backend = %q, want %q",
			snapshot.Backend,
			LinuxFirewallNFTables,
		)
	}

	if len(runner.outputs) != 3 {
		t.Fatalf(
			"commands executed = %d, want 3: %v",
			len(runner.outputs),
			runner.outputs,
		)
	}

	if _, exists := runner.outputs["iptables-save -c -t filter"]; exists {
		t.Fatal("iptables-save must not be used for iptables-nft")
	}
	if _, exists := runner.outputs["ip6tables-save -c -t filter"]; exists {
		t.Fatal("ip6tables-save must not be used for iptables-nft")
	}
}

func TestCollectLinuxPolicySnapshotNativeNFTables(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"nft": true,
		},
		outputs: map[string]string{
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	snapshot, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallNFTables,
		runner,
	)
	if err != nil {
		t.Fatalf("collectLinuxPolicySnapshot() error = %v", err)
	}

	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false")
	}
	if snapshot.Backend != string(LinuxFirewallNFTables) {
		t.Fatalf("Backend = %q", snapshot.Backend)
	}
}

func TestCollectLinuxPolicySnapshotIPTablesNFTRejectsLegacyIPv6(t *testing.T) {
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

	_, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err == nil {
		t.Fatal("expected mixed-backend error")
	}

	if _, exists := runner.outputs["nft -j list ruleset"]; exists {
		t.Fatal("nft collector must not run after backend mismatch")
	}
}

func TestCollectLinuxPolicySnapshotIPTablesNFTRejectsMissingIPv6(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables": true,
			"nft":      true,
		},
		outputs: map[string]string{
			"iptables -V": "iptables v1.8.10 (nf_tables)",
		},
	}

	_, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err == nil {
		t.Fatal("expected missing ip6tables error")
	}
}

func TestCollectLinuxPolicySnapshotIPTablesNFTPropagatesVersionError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":  true,
			"ip6tables": true,
			"nft":       true,
		},
		errors: map[string]error{
			"ip6tables -V": errors.New("permission denied"),
		},
		outputs: map[string]string{
			"iptables -V": "iptables v1.8.10 (nf_tables)",
		},
	}

	_, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTablesNFT,
		runner,
	)
	if err == nil {
		t.Fatal("expected version inspection error")
	}
}

func TestCollectLinuxPolicySnapshotRejectsUnsupportedManager(t *testing.T) {
	_, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallManager("unknown"),
		&mockLinuxCommandRunner{},
	)
	if err == nil {
		t.Fatal("expected unsupported manager error")
	}
}

func TestCollectLinuxPolicySnapshotRejectsNilInputs(t *testing.T) {
	runner := &mockLinuxCommandRunner{}

	if _, err := collectLinuxPolicySnapshot(
		nil,
		LinuxFirewallNFTables,
		runner,
	); err == nil {
		t.Fatal("expected nil context error")
	}

	if _, err := collectLinuxPolicySnapshot(
		context.Background(),
		LinuxFirewallNFTables,
		nil,
	); err == nil {
		t.Fatal("expected nil runner error")
	}
}
