package config

import (
	"strings"
	"testing"
)

func TestLoadFromReadsHealthReaderGID(t *testing.T) {
	input := validYAML + `
health:
  heartbeat_path: "/run/gitgate-health/heartbeat.json"
  reader_gid: 1234
`

	config, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	if config.HealthReaderGID == nil {
		t.Fatal("HealthReaderGID = nil, want 1234")
	}

	if *config.HealthReaderGID != 1234 {
		t.Errorf("HealthReaderGID = %d, want 1234", *config.HealthReaderGID)
	}
}

func TestLoadFromAllowsHealthWithoutReaderGID(t *testing.T) {
	input := validYAML + `
health:
  heartbeat_path: "/run/gitgate-health/heartbeat.json"
`

	config, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	if config.HealthReaderGID != nil {
		t.Errorf("HealthReaderGID = %v, want nil", config.HealthReaderGID)
	}
}

func TestLoadFromRejectsInvalidHealthReaderGID(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{
			name:  "negative GID",
			value: "-1",
		},
		{
			name:  "GID exceeds uint32",
			value: "4294967296",
		},
		{
			name:  "non-numeric GID",
			value: "gitgate-health",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validYAML + `
health:
  reader_gid: ` + test.value + `
`

			if _, err := LoadFrom(strings.NewReader(input)); err == nil {
				t.Fatal("LoadFrom() error = nil, want error")
			}
		})
	}
}

func TestConfigValidateDoesNotModifyHealthReaderGID(t *testing.T) {
	gid := uint32(1234)
	config := validConfig()
	config.HealthReaderGID = &gid

	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}

	if config.HealthReaderGID == nil || *config.HealthReaderGID != gid {
		t.Errorf("HealthReaderGID changed during Validate()")
	}
}
