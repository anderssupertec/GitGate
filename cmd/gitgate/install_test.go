package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestUpdateLinuxFirewallBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	original := `# GitGate configuration
server:
  id: "550e8400-e29b-41d4-a716-446655440000"

github:
  repository: "organization/gitgate-control"
  branch: "main"
  poll_interval: 30s

access:
  global_max_ttl: 24h

firewall:
  mode: preserve
  backend: nftables

state:
  path: "/var/lib/gitgate/state.jsonl"
`

	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	if err := updateLinuxFirewallBackend(path, "iptables-nft"); err != nil {
		t.Fatalf("updateLinuxFirewallBackend() error = %v", err)
	}

	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var values map[string]any
	if err := yaml.Unmarshal(updated, &values); err != nil {
		t.Fatalf("updated YAML is invalid: %v", err)
	}

	firewallConfig, ok := values["firewall"].(map[string]any)
	if !ok {
		t.Fatalf("firewall configuration has unexpected type: %T", values["firewall"])
	}

	if got := firewallConfig["backend"]; got != "iptables-nft" {
		t.Fatalf("firewall.backend = %v, want iptables-nft", got)
	}

	if got := firewallConfig["mode"]; got != "preserve" {
		t.Fatalf("firewall.mode = %v, want preserve", got)
	}

	githubConfig, ok := values["github"].(map[string]any)
	if !ok {
		t.Fatalf("github configuration has unexpected type: %T", values["github"])
	}

	if got := githubConfig["repository"]; got != "organization/gitgate-control" {
		t.Fatalf("github.repository = %v", got)
	}

	stateConfig, ok := values["state"].(map[string]any)
	if !ok {
		t.Fatalf("state configuration has unexpected type: %T", values["state"])
	}

	if got := stateConfig["path"]; got != "/var/lib/gitgate/state.jsonl" {
		t.Fatalf("state.path = %v", got)
	}

	if !strings.Contains(string(updated), "# GitGate configuration") {
		t.Fatal("top-level YAML comment was not preserved")
	}
}

func TestUpdateLinuxFirewallBackendAddsMissingFirewallSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	original := `server:
  id: "550e8400-e29b-41d4-a716-446655440000"
`

	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	if err := updateLinuxFirewallBackend(path, "nftables"); err != nil {
		t.Fatalf("updateLinuxFirewallBackend() error = %v", err)
	}

	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var values map[string]any
	if err := yaml.Unmarshal(updated, &values); err != nil {
		t.Fatalf("updated YAML is invalid: %v", err)
	}

	firewallConfig, ok := values["firewall"].(map[string]any)
	if !ok {
		t.Fatalf("firewall configuration has unexpected type: %T", values["firewall"])
	}

	if got := firewallConfig["backend"]; got != "nftables" {
		t.Fatalf("firewall.backend = %v, want nftables", got)
	}
}

func TestUpdateLinuxFirewallBackendRejectsInvalidBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	if err := os.WriteFile(path, []byte("firewall:\n  mode: preserve\n"), 0600); err != nil {
		t.Fatal(err)
	}

	err := updateLinuxFirewallBackend(path, "ufw")
	if err == nil {
		t.Fatal("expected unsupported backend error")
	}
}

func TestUpdateLinuxFirewallBackendRejectsNonMappingFirewall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	if err := os.WriteFile(path, []byte("firewall: disabled\n"), 0600); err != nil {
		t.Fatal(err)
	}

	err := updateLinuxFirewallBackend(path, "nftables")
	if err == nil {
		t.Fatal("expected firewall mapping error")
	}
}

func TestUpdateLinuxFirewallBackendRejectsMultipleDocuments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	content := `firewall:
  mode: preserve
---
other: document
`

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	err := updateLinuxFirewallBackend(path, "nftables")
	if err == nil {
		t.Fatal("expected multiple YAML documents error")
	}
}
