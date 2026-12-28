package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const iptablesPolicyIPv4Fixture = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:GITGATE_IN - [0:0]
[10:800] -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
[5:300] -A INPUT -p udp -m udp --dport 53 -j DROP
[2:100] -A INPUT -m comment --comment GitGate:anchor:v1 -j GITGATE_IN
[1:60] -A GITGATE_IN -s 192.0.2.10 -p tcp -m tcp --dport 8443 -m comment --comment GitGate:rule:test -j ACCEPT
COMMIT
`

const iptablesPolicyIPv6Fixture = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:GITGATE_IN - [0:0]
[3:200] -A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
[1:60] -A INPUT -m comment --comment GitGate:anchor:v1 -j GITGATE_IN
COMMIT
`

func TestParseIPTablesPolicyProfile(t *testing.T) {
	profile, complete, err := parseIPTablesPolicyProfile(
		iptablesPolicyIPv4Fixture,
		"ipv4",
	)
	if err != nil {
		t.Fatalf("parseIPTablesPolicyProfile() error = %v", err)
	}
	if !complete {
		t.Fatal("profile marked incomplete")
	}
	if profile.InboundDefault != PolicyActionAllow {
		t.Fatalf("InboundDefault = %q", profile.InboundDefault)
	}
	if len(profile.Rules) != 3 {
		t.Fatalf("Rules count = %d, want 3", len(profile.Rules))
	}

	ssh := profile.Rules[0]
	if ssh.Action != PolicyActionAllow ||
		ssh.Protocol != domain.ProtocolTCP ||
		ssh.AnyProtocol ||
		ssh.AnyLocalPort ||
		len(ssh.LocalPorts) != 1 ||
		ssh.LocalPorts[0] != 22 {
		t.Fatalf("unexpected SSH rule: %#v", ssh)
	}

	dns := profile.Rules[1]
	if dns.Action != PolicyActionBlock ||
		dns.Protocol != domain.ProtocolUDP ||
		len(dns.LocalPorts) != 1 ||
		dns.LocalPorts[0] != 53 {
		t.Fatalf("unexpected DNS rule: %#v", dns)
	}

	gitGate := profile.Rules[2]
	if gitGate.Action != PolicyActionAllow ||
		gitGate.Protocol != domain.ProtocolTCP ||
		len(gitGate.LocalPorts) != 1 ||
		gitGate.LocalPorts[0] != 8443 {
		t.Fatalf("unexpected GitGate rule: %#v", gitGate)
	}
}

func TestParseIPTablesPolicyProfileRejectsCustomChains(t *testing.T) {
	input := `*filter
:INPUT ACCEPT [0:0]
:ADMIN_CHAIN - [0:0]
-A INPUT -j ADMIN_CHAIN
-A ADMIN_CHAIN -p tcp --dport 22 -j ACCEPT
COMMIT
`

	_, complete, err := parseIPTablesPolicyProfile(input, "ipv4")
	if err != nil {
		t.Fatalf("parseIPTablesPolicyProfile() error = %v", err)
	}
	if complete {
		t.Fatal("custom chain policy must be marked incomplete")
	}
}

func TestParseIPTablesPolicyProfileRejectsUnsupportedRule(t *testing.T) {
	input := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
COMMIT
`

	_, complete, err := parseIPTablesPolicyProfile(input, "ipv4")
	if err != nil {
		t.Fatalf("parseIPTablesPolicyProfile() error = %v", err)
	}
	if complete {
		t.Fatal("unsupported rule must mark snapshot incomplete")
	}
}

func TestParseIPTablesPolicyProfileRejectsUnknownTarget(t *testing.T) {
	input := `*filter
:INPUT ACCEPT [0:0]
-A INPUT -p tcp --dport 22 -j ADMIN_CHAIN
COMMIT
`

	_, complete, err := parseIPTablesPolicyProfile(input, "ipv4")
	if err != nil {
		t.Fatalf("parseIPTablesPolicyProfile() error = %v", err)
	}
	if complete {
		t.Fatal("unknown target must mark snapshot incomplete")
	}
}

func TestParseIPTablesPolicyProfileRequiresInputChain(t *testing.T) {
	input := `*filter
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
`

	_, complete, err := parseIPTablesPolicyProfile(input, "ipv4")
	if err != nil {
		t.Fatalf("parseIPTablesPolicyProfile() error = %v", err)
	}
	if complete {
		t.Fatal("missing INPUT chain must mark snapshot incomplete")
	}
}

func TestCollectIPTablesPolicySnapshot(t *testing.T) {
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

	snapshot, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("collectIPTablesPolicySnapshot() error = %v", err)
	}
	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false")
	}
	if len(snapshot.Profiles) != 2 {
		t.Fatalf("Profiles count = %d, want 2", len(snapshot.Profiles))
	}
	if snapshot.Profiles[0].InboundDefault != PolicyActionAllow {
		t.Fatalf("IPv4 default = %q", snapshot.Profiles[0].InboundDefault)
	}
	if snapshot.Profiles[1].InboundDefault != PolicyActionBlock {
		t.Fatalf("IPv6 default = %q", snapshot.Profiles[1].InboundDefault)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("snapshot.Validate() error = %v", err)
	}
}

func TestCollectIPTablesPolicySnapshotRejectsMissingIPv6(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":      true,
			"iptables-save": true,
		},
		outputs: map[string]string{
			"iptables -V":                "iptables v1.8.10 (legacy)",
			"iptables-save -c -t filter": iptablesPolicyIPv4Fixture,
		},
	}

	_, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected error when IPv6 firewall cannot be inspected")
	}
}

func TestCollectIPTablesPolicySnapshotRejectsBackendMismatch(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":       true,
			"ip6tables":      true,
			"iptables-save":  true,
			"ip6tables-save": true,
		},
		outputs: map[string]string{
			"iptables -V":  "iptables v1.8.10 (legacy)",
			"ip6tables -V": "ip6tables v1.8.10 (nf_tables)",
		},
	}

	_, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected backend mismatch error")
	}
}

func TestCollectIPTablesPolicySnapshotPropagatesCommandError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{
			"iptables":       true,
			"ip6tables":      true,
			"iptables-save":  true,
			"ip6tables-save": true,
		},
		outputs: map[string]string{
			"iptables -V":  "iptables v1.8.10 (legacy)",
			"ip6tables -V": "ip6tables v1.8.10 (legacy)",
		},
		errors: map[string]error{
			"iptables-save -c -t filter": errors.New("permission denied"),
		},
	}

	_, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err == nil {
		t.Fatal("expected command error")
	}
}

func TestCollectIPTablesPolicySnapshotRejectsNilInputs(t *testing.T) {
	if _, err := collectIPTablesPolicySnapshot(
		nil,
		LinuxFirewallIPTables,
		&mockLinuxCommandRunner{},
	); err == nil {
		t.Fatal("expected nil context error")
	}

	if _, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		nil,
	); err == nil {
		t.Fatal("expected nil runner error")
	}
}

func TestCollectIPTablesPolicySnapshotUsesReadOnlyCommands(t *testing.T) {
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

	_, err := collectIPTablesPolicySnapshot(
		context.Background(),
		LinuxFirewallIPTables,
		runner,
	)
	if err != nil {
		t.Fatalf("collectIPTablesPolicySnapshot() error = %v", err)
	}

	for command := range runner.outputs {
		fields := strings.Fields(command)
		for _, field := range fields {
			switch field {
			case "-A", "-I", "-D", "-F", "-X", "-P", "-N":
				t.Fatalf("collector attempted a modifying command: %q", command)
			}
		}
	}
}
