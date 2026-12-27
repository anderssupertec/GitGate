package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const validYAML = `
server:
  id: "550e8400-e29b-41d4-a716-446655440000"

github:
  repository: "organization/gitgate-control"
  branch: "main"
  poll_interval: 30s

access:
  global_max_ttl: 24h

firewall:
  mode: secure
  permanent_allowed_ports:
    - protocol: tcp
      port: 22
    - protocol: tcp
      port: 443

state:
  path: 'C:\ProgramData\GitGate\state.jsonl'
`

func TestLoadFromValidYAML(t *testing.T) {
	config, err := LoadFrom(strings.NewReader(validYAML))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	if config.ServerID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("ServerID = %q", config.ServerID)
	}

	if config.ControlRepo != "organization/gitgate-control" {
		t.Errorf("ControlRepo = %q", config.ControlRepo)
	}

	if config.Branch != "main" {
		t.Errorf("Branch = %q, want main", config.Branch)
	}

	if config.PollInterval != 30*time.Second {
		t.Errorf("PollInterval = %v, want 30s", config.PollInterval)
	}

	if config.GlobalMaxTTL != 24*time.Hour {
		t.Errorf("GlobalMaxTTL = %v, want 24h", config.GlobalMaxTTL)
	}

	if config.FirewallMode != domain.FirewallModeSecure {
		t.Errorf("FirewallMode = %q", config.FirewallMode)
	}

	if config.StatePath != `C:\ProgramData\GitGate\state.jsonl` {
		t.Errorf("StatePath = %q", config.StatePath)
	}

	if config.HealthHeartbeatPath != "" {
		t.Errorf("HealthHeartbeatPath = %q, want empty", config.HealthHeartbeatPath)
	}

	if got, want := config.EffectiveHeartbeatPath(), config.StatePath+".heartbeat"; got != want {
		t.Errorf("EffectiveHeartbeatPath() = %q, want %q", got, want)
	}

	if len(config.PermanentAllowedPorts) != 2 {
		t.Fatalf(
			"PermanentAllowedPorts length = %d, want 2",
			len(config.PermanentAllowedPorts),
		)
	}

	expectedPorts := []PermanentAllowedPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
		{Protocol: domain.ProtocolTCP, Port: 443},
	}

	for i, expected := range expectedPorts {
		if config.PermanentAllowedPorts[i] != expected {
			t.Errorf(
				"PermanentAllowedPorts[%d] = %+v, want %+v",
				i,
				config.PermanentAllowedPorts[i],
				expected,
			)
		}
	}
}

func TestLoadFromReadsHealthHeartbeatPath(t *testing.T) {
	input := validYAML + `
health:
  heartbeat_path: "/run/gitgate-health/heartbeat.json"
`

	config, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	const expected = "/run/gitgate-health/heartbeat.json"

	if config.HealthHeartbeatPath != expected {
		t.Errorf(
			"HealthHeartbeatPath = %q, want %q",
			config.HealthHeartbeatPath,
			expected,
		)
	}

	if got := config.EffectiveHeartbeatPath(); got != expected {
		t.Errorf(
			"EffectiveHeartbeatPath() = %q, want %q",
			got,
			expected,
		)
	}
}

func TestLoadFromRejectsInvalidHealthHeartbeatPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "whitespace only",
			path: "   ",
			want: "health heartbeat path",
		},
		{
			name: "leading whitespace",
			path: " /run/gitgate-health/heartbeat.json",
			want: "surrounding whitespace",
		},
		{
			name: "trailing whitespace",
			path: "/run/gitgate-health/heartbeat.json ",
			want: "surrounding whitespace",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validYAML + fmt.Sprintf(
				"\nhealth:\n  heartbeat_path: %q\n",
				test.path,
			)

			_, err := LoadFrom(strings.NewReader(input))
			if err == nil {
				t.Fatal("LoadFrom() error = nil, want error")
			}

			if !strings.Contains(
				strings.ToLower(err.Error()),
				strings.ToLower(test.want),
			) {
				t.Fatalf(
					"LoadFrom() error = %q, want it to contain %q",
					err,
					test.want,
				)
			}
		})
	}
}

func TestLoadFromAcceptsUppercaseProtocol(t *testing.T) {
	input := strings.Replace(
		validYAML,
		"protocol: tcp",
		"protocol: TCP",
		1,
	)

	config, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	if config.PermanentAllowedPorts[0].Protocol != domain.ProtocolTCP {
		t.Errorf(
			"Protocol = %q, want %q",
			config.PermanentAllowedPorts[0].Protocol,
			domain.ProtocolTCP,
		)
	}
}

func TestLoadFromRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "empty input",
			input: "",
			want:  "empty",
		},
		{
			name:  "invalid YAML",
			input: "server: [invalid",
			want:  "decode YAML",
		},
		{
			name: "unknown field",
			input: validYAML + `
unknown_field: true
`,
			want: "unknown_field",
		},
		{
			name: "unknown health field",
			input: validYAML + `
health:
  unknown_field: true
`,
			want: "unknown_field",
		},
		{
			name: "GitHub token field",
			input: strings.Replace(
				validYAML,
				"  branch: \"main\"\n",
				"  token: \"secret\"\n  branch: \"main\"\n",
				1,
			),
			want: "token",
		},
		{
			name: "multiple YAML documents",
			input: validYAML + `
---
server:
  id: "550e8400-e29b-41d4-a716-446655440000"
`,
			want: "exactly one YAML document",
		},
		{
			name: "invalid polling duration",
			input: strings.Replace(
				validYAML,
				"poll_interval: 30s",
				"poll_interval: invalid",
				1,
			),
			want: "poll_interval",
		},
		{
			name: "invalid maximum TTL",
			input: strings.Replace(
				validYAML,
				"global_max_ttl: 24h",
				"global_max_ttl: invalid",
				1,
			),
			want: "global_max_ttl",
		},
		{
			name: "zero permanent port",
			input: strings.Replace(
				validYAML,
				"port: 22",
				"port: 0",
				1,
			),
			want: "permanent port",
		},
		{
			name: "invalid server ID",
			input: strings.Replace(
				validYAML,
				"550e8400-e29b-41d4-a716-446655440000",
				"invalid",
				1,
			),
			want: "UUIDv4",
		},
		{
			name: "missing branch",
			input: strings.Replace(
				validYAML,
				"  branch: \"main\"\n",
				"",
				1,
			),
			want: "branch",
		},
		{
			name: "port exceeds uint16",
			input: strings.Replace(
				validYAML,
				"port: 22",
				fmt.Sprintf("port: %d", 65536),
				1,
			),
			want: "decode YAML",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := LoadFrom(strings.NewReader(test.input))
			if err == nil {
				t.Fatal("LoadFrom() error = nil, want error")
			}

			if !strings.Contains(
				strings.ToLower(err.Error()),
				strings.ToLower(test.want),
			) {
				t.Fatalf(
					"LoadFrom() error = %q, want it to contain %q",
					err,
					test.want,
				)
			}
		})
	}
}

func TestLoadFromRejectsOversizedInput(t *testing.T) {
	input := strings.Repeat(" ", maxConfigFileSize+1)

	_, err := LoadFrom(strings.NewReader(input))
	if err == nil {
		t.Fatal("LoadFrom() error = nil, want oversized input error")
	}

	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadFrom() error = %q, want size limit error", err)
	}
}

func TestLoadFromRejectsNilReader(t *testing.T) {
	_, err := LoadFrom(nil)
	if err == nil {
		t.Fatal("LoadFrom(nil) error = nil, want error")
	}
}

func TestLoadReadsConfigurationFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(validYAML), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	config, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if config.Branch != "main" {
		t.Errorf("Branch = %q, want main", config.Branch)
	}
}

func TestLoadRejectsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want missing file error")
	}
}
