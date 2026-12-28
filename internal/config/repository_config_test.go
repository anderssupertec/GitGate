package config

import (
	"strings"
	"testing"
	"time"
)

const validRepositoryYAML = `
server:
  id: "550e8400-e29b-41d4-a716-446655440000"

repository:
  provider: github
  url: "https://github.com/organization/gitgate-control"
  branch: main

poll_interval: 30s

access:
  global_max_ttl: 24h

firewall:
  mode: preserve

state:
  path: "/var/lib/gitgate/state.jsonl"
`

func TestLoadFromProviderNeutralRepositoryConfig(t *testing.T) {
	cfg, err := LoadFrom(strings.NewReader(validRepositoryYAML))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}

	if cfg.RepositoryProvider != RepositoryProviderGitHub {
		t.Errorf("RepositoryProvider = %q, want %q",
			cfg.RepositoryProvider, RepositoryProviderGitHub)
	}

	if cfg.RepositoryURL != "https://github.com/organization/gitgate-control" {
		t.Errorf("RepositoryURL = %q", cfg.RepositoryURL)
	}

	if cfg.ControlRepo != "organization/gitgate-control" {
		t.Errorf("ControlRepo = %q", cfg.ControlRepo)
	}

	if cfg.Branch != "main" {
		t.Errorf("Branch = %q, want main", cfg.Branch)
	}

	if cfg.PollInterval != 30*time.Second {
		t.Errorf("PollInterval = %v, want 30s", cfg.PollInterval)
	}

	if cfg.EffectiveRepositoryProvider() != RepositoryProviderGitHub {
		t.Errorf("EffectiveRepositoryProvider() = %q",
			cfg.EffectiveRepositoryProvider())
	}

	if cfg.EffectiveRepositoryURL() != cfg.RepositoryURL {
		t.Errorf("EffectiveRepositoryURL() = %q",
			cfg.EffectiveRepositoryURL())
	}
}

func TestLoadFromAcceptsSupportedProviderNames(t *testing.T) {
	providers := []string{
		RepositoryProviderGitHub,
		RepositoryProviderGitLab,
		RepositoryProviderGitea,
		RepositoryProviderForgejo,
		RepositoryProviderBitbucket,
	}

	for _, provider := range providers {
		t.Run(provider, func(t *testing.T) {
			input := strings.Replace(
				validRepositoryYAML,
				"provider: github",
				"provider: "+provider,
				1,
			)

			cfg, err := LoadFrom(strings.NewReader(input))
			if err != nil {
				t.Fatalf("LoadFrom() error = %v", err)
			}

			if cfg.RepositoryProvider != provider {
				t.Errorf("RepositoryProvider = %q, want %q",
					cfg.RepositoryProvider, provider)
			}
		})
	}
}

func TestLoadFromNormalizesProviderName(t *testing.T) {
	input := strings.Replace(
		validRepositoryYAML,
		"provider: github",
		"provider: GitHub",
		1,
	)

	cfg, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}

	if cfg.RepositoryProvider != RepositoryProviderGitHub {
		t.Errorf("RepositoryProvider = %q, want %q",
			cfg.RepositoryProvider, RepositoryProviderGitHub)
	}
}

func TestLoadFromRejectsMixedRepositoryFormats(t *testing.T) {
	input := validRepositoryYAML + `
github:
  repository: "organization/another-repository"
  branch: main
  poll_interval: 30s
`

	_, err := LoadFrom(strings.NewReader(input))
	if err == nil {
		t.Fatal("LoadFrom() error = nil, want mixed-format error")
	}

	if !strings.Contains(err.Error(), "not both") {
		t.Fatalf("LoadFrom() error = %q, want mixed-format error", err)
	}
}

func TestLoadFromRejectsInvalidRepositorySettings(t *testing.T) {
	tests := []struct {
		name        string
		replacement string
		want        string
	}{
		{
			name:        "missing provider",
			replacement: "  provider: github\n",
			want:        "repository.provider",
		},
		{
			name:        "missing URL",
			replacement: "  url: \"https://github.com/organization/gitgate-control\"\n",
			want:        "repository.url",
		},
		{
			name:        "unsupported provider",
			replacement: "  provider: unknown\n",
			want:        "unsupported repository provider",
		},
		{
			name:        "invalid URL scheme",
			replacement: "  url: \"ftp://github.com/organization/gitgate-control\"\n",
			want:        "absolute HTTP or HTTPS",
		},
		{
			name:        "URL with credentials",
			replacement: "  url: \"https://user:password@github.com/organization/gitgate-control\"\n",
			want:        "without credentials",
		},
		{
			name:        "URL with query",
			replacement: "  url: \"https://github.com/organization/gitgate-control?token=secret\"\n",
			want:        "without credentials",
		},
		{
			name:        "GitHub URL with extra path",
			replacement: "  url: \"https://github.com/organization/gitgate-control/extra\"\n",
			want:        "owner/repository",
		},
		{
			name:        "repository URL without repository name",
			replacement: "  url: \"https://git.example.com/organization\"\n",
			want:        "owner and repository",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validRepositoryYAML

			switch test.name {
			case "missing provider":
				input = strings.Replace(input, test.replacement, "", 1)
			case "missing URL":
				input = strings.Replace(input, test.replacement, "", 1)
			default:
				var old string
				if strings.HasPrefix(test.replacement, "  provider:") {
					old = "  provider: github\n"
				} else {
					old = "  url: \"https://github.com/organization/gitgate-control\"\n"
				}
				input = strings.Replace(input, old, test.replacement, 1)
			}

			_, err := LoadFrom(strings.NewReader(input))
			if err == nil {
				t.Fatal("LoadFrom() error = nil, want error")
			}

			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.want)) {
				t.Fatalf("LoadFrom() error = %q, want it to contain %q",
					err, test.want)
			}
		})
	}
}

func TestConfigEffectiveRepositoryURLSupportsLegacyConfig(t *testing.T) {
	cfg := Config{
		ControlRepo: "organization/gitgate-control",
	}

	const expected = "https://github.com/organization/gitgate-control"

	if got := cfg.EffectiveRepositoryURL(); got != expected {
		t.Errorf("EffectiveRepositoryURL() = %q, want %q", got, expected)
	}
}
