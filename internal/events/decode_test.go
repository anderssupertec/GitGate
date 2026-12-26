package events

import (
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestDecodeAccessEvent(t *testing.T) {
	data := []byte(`{
		"id": "000001",
		"targets": {
			"servers": ["server-001"],
			"tags": ["production"]
		},
		"source_ip": "203.0.113.10",
		"protocol": "tcp",
		"ports": [22, 443],
		"duration": "30m"
	}`)

	event, err := DecodeAccessEvent(data)
	if err != nil {
		t.Fatalf("DecodeAccessEvent() error = %v", err)
	}

	if event.ID != "000001" {
		t.Errorf("ID = %q, want %q", event.ID, "000001")
	}
	if event.SourceIP.String() != "203.0.113.10" {
		t.Errorf("SourceIP = %q", event.SourceIP)
	}
	if event.Protocol != domain.ProtocolTCP {
		t.Errorf("Protocol = %q, want %q", event.Protocol, domain.ProtocolTCP)
	}
	if len(event.Ports) != 2 || event.Ports[0] != 22 || event.Ports[1] != 443 {
		t.Errorf("Ports = %v, want [22 443]", event.Ports)
	}
	if event.Duration != 30*time.Minute {
		t.Errorf("Duration = %v, want 30m", event.Duration)
	}
}

func TestDecodeAccessEventRejectsInvalidJSON(t *testing.T) {
	_, err := DecodeAccessEvent([]byte(`{"id":`))
	if err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
}

func TestDecodeAccessEventRejectsInvalidIP(t *testing.T) {
	data := []byte(`{
		"id": "000001",
		"source_ip": "not-an-ip",
		"duration": "30m"
	}`)

	_, err := DecodeAccessEvent(data)
	if err == nil {
		t.Fatal("expected an error for invalid IP address")
	}
}

func TestParseEventDuration(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
	}{
		{"15m", 15 * time.Minute},
		{"1h", time.Hour},
		{"12h", 12 * time.Hour},
		{"2d", 48 * time.Hour},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := parseEventDuration(tt.input)
			if err != nil {
				t.Fatalf("parseEventDuration() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseEventDurationRejectsInvalidValues(t *testing.T) {
	tests := []string{
		"",
		"0m",
		"-1h",
		"30",
		"1s",
		"abc",
		"1.5h",
		"999999999999999999999d",
	}

	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			if _, err := parseEventDuration(input); err == nil {
				t.Fatalf("expected an error for %q", input)
			}
		})
	}
}
