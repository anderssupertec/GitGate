package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/anderssupertec/GitGate/internal/config"
	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestParseInstallPermanentPorts(t *testing.T) {
	ports, err := parseInstallPermanentPorts("22/tcp,443/tcp,53/udp")
	if err != nil {
		t.Fatalf("parseInstallPermanentPorts() error = %v", err)
	}

	if len(ports) != 3 {
		t.Fatalf("got %d ports, want 3", len(ports))
	}

	want := []config.PermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
		{Protocol: domain.ProtocolTCP, Port: 443},
		{Protocol: domain.ProtocolUDP, Port: 53},
	}

	for i := range want {
		if ports[i] != want[i] {
			t.Errorf("ports[%d] = %+v, want %+v", i, ports[i], want[i])
		}
	}
}

func TestParseInstallPermanentPortsRejectsInvalidValues(t *testing.T) {
	tests := []string{
		"0/tcp",
		"65536/tcp",
		"22/sctp",
		"22",
		"22/tcp,",
		"22/tcp,22/tcp",
		"abc/tcp",
	}

	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			if _, err := parseInstallPermanentPorts(input); err == nil {
				t.Fatalf("parseInstallPermanentPorts(%q) expected error", input)
			}
		})
	}
}

func TestValidateInstallRepository(t *testing.T) {
	valid := []string{
		"owner/repository",
		"organization/gitgate-control",
	}

	for _, value := range valid {
		if err := validateInstallRepository(value); err != nil {
			t.Errorf("validateInstallRepository(%q) error = %v", value, err)
		}
	}

	invalid := []string{
		"",
		"owner",
		"/repository",
		"owner/",
		"owner/repository/extra",
		"owner/repository with spaces",
		" owner/repository",
	}

	for _, value := range invalid {
		if err := validateInstallRepository(value); err == nil {
			t.Errorf("validateInstallRepository(%q) expected error", value)
		}
	}
}

func TestWriteAutomatedInstallConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")
	serverID := "550e8400-e29b-41d4-a716-446655440000"

	ports := []config.PermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
		{Protocol: domain.ProtocolTCP, Port: 443},
	}

	if err := writeAutomatedInstallConfig(
		path,
		config.RepositoryProviderGitHub,
		"https://github.com/organization/gitgate-control",
		"main",
		serverID,
		config.LinuxFirewallBackendNFTables,
		string(domain.FirewallModeSecure),
		ports,
	); err != nil {
		t.Fatalf("writeAutomatedInstallConfig() error = %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}

	if cfg.ServerID != serverID {
		t.Errorf("ServerID = %q, want %q", cfg.ServerID, serverID)
	}
	if cfg.EffectiveRepositoryProvider() != config.RepositoryProviderGitHub {
		t.Errorf("RepositoryProvider = %q", cfg.EffectiveRepositoryProvider())
	}
	if cfg.EffectiveRepositoryURL() != "https://github.com/organization/gitgate-control" {
		t.Errorf("RepositoryURL = %q", cfg.EffectiveRepositoryURL())
	}
	if cfg.Branch != "main" {
		t.Errorf("Branch = %q, want main", cfg.Branch)
	}
	if cfg.FirewallMode != domain.FirewallModeSecure {
		t.Errorf("FirewallMode = %q, want secure", cfg.FirewallMode)
	}
	if cfg.LinuxFirewallBackend != config.LinuxFirewallBackendNFTables {
		t.Errorf("LinuxFirewallBackend = %q", cfg.LinuxFirewallBackend)
	}
	if len(cfg.PermanentAllowedPorts) != 2 {
		t.Fatalf("PermanentAllowedPorts length = %d, want 2", len(cfg.PermanentAllowedPorts))
	}
	if cfg.PermanentAllowedPorts[0].Port != 22 ||
		cfg.PermanentAllowedPorts[1].Port != 443 {
		t.Errorf("PermanentAllowedPorts = %+v", cfg.PermanentAllowedPorts)
	}
}

func TestWriteAutomatedInstallConfigSupportsAllProviders(t *testing.T) {
	tests := []struct {
		provider string
		repoURL  string
	}{
		{
			provider: config.RepositoryProviderGitHub,
			repoURL:  "https://github.com/owner/repository",
		},
		{
			provider: config.RepositoryProviderGitLab,
			repoURL:  "https://gitlab.example.com/group/repository",
		},
		{
			provider: config.RepositoryProviderGitea,
			repoURL:  "https://git.example.com/owner/repository",
		},
		{
			provider: config.RepositoryProviderForgejo,
			repoURL:  "https://code.example.com/owner/repository",
		},
		{
			provider: config.RepositoryProviderBitbucket,
			repoURL:  "https://bitbucket.org/workspace/repository",
		},
	}

	for _, test := range tests {
		t.Run(test.provider, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gitgate.yaml")

			err := writeAutomatedInstallConfig(
				path,
				test.provider,
				test.repoURL,
				"main",
				"550e8400-e29b-41d4-a716-446655440000",
				config.LinuxFirewallBackendNFTables,
				string(domain.FirewallModePreserve),
				nil,
			)
			if err != nil {
				t.Fatalf("writeAutomatedInstallConfig() error = %v", err)
			}

			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("config.Load() error = %v", err)
			}

			if got := cfg.EffectiveRepositoryProvider(); got != test.provider {
				t.Errorf("provider = %q, want %q", got, test.provider)
			}
			if got := cfg.EffectiveRepositoryURL(); got != test.repoURL {
				t.Errorf("repository URL = %q, want %q", got, test.repoURL)
			}
		})
	}
}

func TestWriteAutomatedInstallConfigRejectsInvalidProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")

	err := writeAutomatedInstallConfig(
		path,
		"unknown",
		"https://example.com/owner/repository",
		"main",
		"550e8400-e29b-41d4-a716-446655440000",
		config.LinuxFirewallBackendNFTables,
		string(domain.FirewallModePreserve),
		nil,
	)
	if err == nil {
		t.Fatal("expected unsupported provider error")
	}
}

func TestWriteAutomatedInstallConfigDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitgate.yaml")
	original := []byte("existing configuration\n")

	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	err := writeAutomatedInstallConfig(
		path,
		config.RepositoryProviderGitHub,
		"https://github.com/organization/gitgate-control",
		"main",
		"550e8400-e29b-41d4-a716-446655440000",
		config.LinuxFirewallBackendNFTables,
		string(domain.FirewallModePreserve),
		nil,
	)
	if err == nil {
		t.Fatal("expected existing configuration error")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("existing configuration was changed: %q", got)
	}
}
