package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func validConfig() Config {
	return Config{
		ServerID:     "550e8400-e29b-41d4-a716-446655440000",
		ControlRepo:  "organization/gitgate-control",
		Branch:       "main",
		FirewallMode: domain.FirewallModeSecure,
		PermanentAllowedPorts: []PermanentAllowedPort{
			{
				Protocol: domain.ProtocolTCP,
				Port:     22,
			},
		},
		PollInterval: time.Duration(30) * time.Second,
		GlobalMaxTTL: time.Duration(24) * time.Hour,
		StatePath:    `C:\ProgramData\GitGate\state.jsonl`,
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
			name: "empty branch",
			modify: func(c *Config) {
				c.Branch = ""
			},
			want: "branch",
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
			name: "zero global max TTL",
			modify: func(c *Config) {
				c.GlobalMaxTTL = 0
			},
			want: "greater than zero",
		},
		{
			name: "negative global max TTL",
			modify: func(c *Config) {
				c.GlobalMaxTTL = -time.Hour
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
		{
			name: "whitespace health heartbeat path",
			modify: func(c *Config) {
				c.HealthHeartbeatPath = "   "
			},
			want: "health heartbeat path",
		},
		{
			name: "health heartbeat path with surrounding whitespace",
			modify: func(c *Config) {
				c.HealthHeartbeatPath = " /var/run/gitgate/heartbeat.json "
			},
			want: "surrounding whitespace",
		},
		{
			name: "unsupported permanent port protocol",
			modify: func(c *Config) {
				c.PermanentAllowedPorts[0].Protocol = "icmp"
			},
			want: "protocol",
		},
		{
			name: "zero permanent port",
			modify: func(c *Config) {
				c.PermanentAllowedPorts[0].Port = 0
			},
			want: "port",
		},
		{
			name: "duplicate permanent port",
			modify: func(c *Config) {
				c.PermanentAllowedPorts = append(
					c.PermanentAllowedPorts,
					c.PermanentAllowedPorts[0],
				)
			},
			want: "duplicate",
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

			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.want)) {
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

func TestConfigEffectiveHeartbeatPath(t *testing.T) {
	tests := []struct {
		name           string
		configuredPath string
		want           string
	}{
		{
			name: "legacy fallback",
			want: `C:\ProgramData\GitGate\state.jsonl.heartbeat`,
		},
		{
			name:           "configured path",
			configuredPath: `C:\ProgramData\GitGate\Health\heartbeat.json`,
			want:           `C:\ProgramData\GitGate\Health\heartbeat.json`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := validConfig()
			config.HealthHeartbeatPath = test.configuredPath

			if got := config.EffectiveHeartbeatPath(); got != test.want {
				t.Errorf(
					"EffectiveHeartbeatPath() = %q, want %q",
					got,
					test.want,
				)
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

	if !reflect.DeepEqual(config, original) {
		t.Fatalf(
			"Validate() modified config: got %+v, want %+v",
			config,
			original,
		)
	}
}
