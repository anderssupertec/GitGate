package config

import (
	"strings"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func validConfig() Config {
	return Config{
		ServerID:     "550e8400-e29b-41d4-a716-446655440000",
		ControlRepo:  "organization/gitgate-control",
		Token:        "test-token",
		FirewallMode: domain.FirewallModeSecure,
		PollInterval: 30 * time.Second,
		StatePath:    "C:\\ProgramData\\GitGate\\state.jsonl",
	}
}

func TestConfigValidateAcceptsValidConfig(t *testing.T) {
	config := validConfig()

	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestConfigValidateRejectsInvalidFields(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Config)
		want   string
	}{
		{
			name: "empty server ID",
			modify: func(c *Config) {
				c.ServerID = ""
			},
			want: "UUIDv4",
		},
		{
			name: "invalid server ID",
			modify: func(c *Config) {
				c.ServerID = "not-a-uuid"
			},
			want: "UUIDv4",
		},
		{
			name: "UUID with wrong version",
			modify: func(c *Config) {
				c.ServerID = "550e8400-e29b-11d4-a716-446655440000"
			},
			want: "UUIDv4",
		},
		{
			name: "UUID with invalid variant",
			modify: func(c *Config) {
				c.ServerID = "550e8400-e29b-41d4-7716-446655440000"
			},
			want: "UUIDv4",
		},
		{
			name: "empty control repository",
			modify: func(c *Config) {
				c.ControlRepo = ""
			},
			want: "owner/repository",
		},
		{
			name: "control repository without owner",
			modify: func(c *Config) {
				c.ControlRepo = "/repository"
			},
			want: "owner/repository",
		},
		{
			name: "control repository without repository name",
			modify: func(c *Config) {
				c.ControlRepo = "owner/"
			},
			want: "owner/repository",
		},
		{
			name: "control repository with extra component",
			modify: func(c *Config) {
				c.ControlRepo = "owner/repository/extra"
			},
			want: "owner/repository",
		},
		{
			name: "control repository with whitespace",
			modify: func(c *Config) {
				c.ControlRepo = "owner/repo name"
			},
			want: "whitespace",
		},
		{
			name: "empty token",
			modify: func(c *Config) {
				c.Token = ""
			},
			want: "token is required",
		},
		{
			name: "whitespace token",
			modify: func(c *Config) {
				c.Token = "   "
			},
			want: "token is required",
		},
		{
			name: "unsupported firewall mode",
			modify: func(c *Config) {
				c.FirewallMode = "unknown"
			},
			want: "unsupported firewall mode",
		},
		{
			name: "empty firewall mode",
			modify: func(c *Config) {
				c.FirewallMode = ""
			},
			want: "unsupported firewall mode",
		},
		{
			name: "zero poll interval",
			modify: func(c *Config) {
				c.PollInterval = 0
			},
			want: "greater than zero",
		},
		{
			name: "negative poll interval",
			modify: func(c *Config) {
				c.PollInterval = -time.Second
			},
			want: "greater than zero",
		},
		{
			name: "empty state path",
			modify: func(c *Config) {
				c.StatePath = ""
			},
			want: "state path is required",
		},
		{
			name: "whitespace state path",
			modify: func(c *Config) {
				c.StatePath = "   "
			},
			want: "state path is required",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig()
			test.modify(&config)

			err := config.Validate()
			if err == nil {
				t.Fatal("Validate() error = nil, want error")
			}

			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf(
					"Validate() error = %q, want it to contain %q",
					err,
					test.want,
				)
			}
		})
	}
}

func TestConfigValidateAcceptsBothFirewallModes(t *testing.T) {
	modes := []domain.FirewallMode{
		domain.FirewallModePreserve,
		domain.FirewallModeSecure,
	}

	for _, mode := range modes {
		t.Run(string(mode), func(t *testing.T) {
			config := validConfig()
			config.FirewallMode = mode

			if err := config.Validate(); err != nil {
				t.Fatalf("Validate() error = %v, want nil", err)
			}
		})
	}
}

func TestConfigValidateDoesNotModifyConfig(t *testing.T) {
	config := validConfig()
	original := config

	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}

	if config != original {
		t.Fatalf("Validate() modified config: got %+v, want %+v", config, original)
	}
}
