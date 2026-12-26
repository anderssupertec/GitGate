package events

import (
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestDecodeAccessEvents(t *testing.T) {
	data := []byte(`
events:
  - id: "000001"
    targets:
      servers:
        - server-01
      tags:
        - production
    access:
      source_ip: "203.0.113.10"
      protocol: tcp
      ports:
        - 22
        - 443
      duration: 30m

  - id: "000002"
    targets:
      tags:
        - production
    access:
      source_ip: "203.0.113.20"
      protocol: udp
      ports:
        - 51820
      duration: 2h
`)

	events, err := DecodeAccessEvents(data)
	if err != nil {
		t.Fatalf("DecodeAccessEvents() error = %v", err)
	}

	if len(events) != 2 {
		t.Fatalf("events count = %d, want 2", len(events))
	}

	first := events[0]

	if first.ID != "000001" {
		t.Errorf("first ID = %q, want %q", first.ID, "000001")
	}

	if first.Protocol != domain.ProtocolTCP {
		t.Errorf("first protocol = %q, want tcp", first.Protocol)
	}

	if len(first.Ports) != 2 || first.Ports[0] != 22 || first.Ports[1] != 443 {
		t.Errorf("first ports = %v, want [22 443]", first.Ports)
	}

	if first.Duration != 30*time.Minute {
		t.Errorf("first duration = %v, want 30m", first.Duration)
	}

	if len(first.Targets.Servers) != 1 || first.Targets.Servers[0] != "server-01" {
		t.Errorf("first servers = %v, want [server-01]", first.Targets.Servers)
	}

	if len(first.Targets.Tags) != 1 || first.Targets.Tags[0] != "production" {
		t.Errorf("first tags = %v, want [production]", first.Targets.Tags)
	}

	second := events[1]

	if second.ID != "000002" {
		t.Errorf("second ID = %q, want %q", second.ID, "000002")
	}

	if second.Protocol != domain.ProtocolUDP {
		t.Errorf("second protocol = %q, want udp", second.Protocol)
	}

	if second.Duration != 2*time.Hour {
		t.Errorf("second duration = %v, want 2h", second.Duration)
	}

	if len(second.Ports) != 1 || second.Ports[0] != 51820 {
		t.Errorf("second ports = %v, want [51820]", second.Ports)
	}
}

func TestDecodeAccessEventsEmptyList(t *testing.T) {
	data := []byte("events: []")

	events, err := DecodeAccessEvents(data)
	if err != nil {
		t.Fatalf("DecodeAccessEvents() error = %v", err)
	}

	if len(events) != 0 {
		t.Errorf("events count = %d, want 0", len(events))
	}
}

func TestDecodeAccessEventsMissingList(t *testing.T) {
	data := []byte("other: value")

	_, err := DecodeAccessEvents(data)
	if err == nil {
		t.Fatal("expected error for missing events list")
	}
}

func TestDecodeAccessEventsInvalidYAML(t *testing.T) {
	data := []byte("events: [")

	_, err := DecodeAccessEvents(data)
	if err == nil {
		t.Fatal("expected YAML decoding error")
	}
}

func TestDecodeAccessEventsInvalidSourceIP(t *testing.T) {
	data := []byte(`
events:
  - id: "000001"
    targets:
      servers:
        - server-01
    access:
      source_ip: "invalid-ip"
      protocol: tcp
      ports:
        - 22
      duration: 30m
`)

	_, err := DecodeAccessEvents(data)
	if err == nil {
		t.Fatal("expected invalid source IP error")
	}
}

func TestDecodeAccessEventsInvalidDuration(t *testing.T) {
	data := []byte(`
events:
  - id: "000001"
    targets:
      servers:
        - server-01
    access:
      source_ip: "203.0.113.10"
      protocol: tcp
      ports:
        - 22
      duration: 30s
`)

	_, err := DecodeAccessEvents(data)
	if err == nil {
		t.Fatal("expected invalid duration error")
	}
}
