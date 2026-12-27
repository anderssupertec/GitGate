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

	if config.HealthReaderSID != "" {
		t.Errorf("HealthReaderSID = %q, want empty", config.HealthReaderSID)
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

func TestLoadFromReadsHealthReaderSID(t *testing.T) {
	input := validYAML + `
health:
  heartbeat_path: 'C:\ProgramData\GitGate\Health\heartbeat.json'
  reader_sid: "S-1-5-21-123456789-234567890-345678901-1001"
`

	config, err := LoadFrom(strings.NewReader(input))
	if err != nil {
		t.Fatalf("LoadFrom() error = %v, want nil", err)
	}

	want := "S-1-5-21-123456789-234567890-345678901-1001"
	if config.HealthReaderSID != want {
		t.Errorf("HealthReaderSID = %q, want %q", config.HealthReaderSID, want)
	}
}

func TestLoadFromRejectsInvalidHealthReaderSID(t *testing.T) {
	tests := []struct {
		name string
		sid  string
	}{
		{
			name: "missing revision",
			sid:  "S-5-21-1234",
		},
		{
			name: "unsupported revision",
			sid:  "S-2-5-21-1234",
		},
		{
			name: "missing authority",
			sid:  "S-1--1234",
		},
		{
			name: "non-numeric authority",
			sid:  "S-1-NT-1234",
		},
		{
			name: "authority exceeds 48 bits",
			sid:  "S-1-281474976710656-1234",
		},
		{
			name: "empty subauthority",
			sid:  "S-1-5-",
		},
		{
			name: "subauthority exceeds 32 bits",
			sid:  "S-1-5-4294967296",
		},
		{
			name: "too many subauthorities",
			sid:  "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
		},
		{
			name: "surrounding whitespace",
			sid:  " S-1-5-18 ",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := validYAML + `
health:
  reader_sid: "` + test.sid + `"
`

			if _, err := LoadFrom(strings.NewReader(input)); err == nil {
				t.Fatalf("LoadFrom() error = nil, want error for SID %q", test.sid)
			}
		})
	}
}

func TestLoadFromRejectsBothHealthReaderIdentifiers(t *testing.T) {
	input := validYAML + `
health:
  reader_gid: 1234
  reader_sid: "S-1-5-18"
`

	if _, err := LoadFrom(strings.NewReader(input)); err == nil {
		t.Fatal("LoadFrom() error = nil, want mutually exclusive reader identifiers error")
	}
}

func TestConfigValidateDoesNotModifyHealthReaderSID(t *testing.T) {
	config := validConfig()
	config.HealthReaderSID = "S-1-5-18"

	if err := config.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}

	if config.HealthReaderSID != "S-1-5-18" {
		t.Errorf("HealthReaderSID changed during Validate()")
	}
}
