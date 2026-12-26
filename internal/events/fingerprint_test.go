package events

import (
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestCalculateFingerprintIsDeterministic(t *testing.T) {
	event := validAccessEvent()

	first, err := CalculateFingerprint(event)
	if err != nil {
		t.Fatal(err)
	}

	second, err := CalculateFingerprint(event)
	if err != nil {
		t.Fatal(err)
	}

	if first != second {
		t.Fatal("identical events produced different fingerprints")
	}
}

func TestCalculateFingerprintIgnoresOrder(t *testing.T) {
	firstEvent := validAccessEvent()
	firstEvent.Targets.Servers = []string{"server-001", "server-002"}
	firstEvent.Targets.Tags = []string{"production", "web"}

	secondEvent := validAccessEvent()
	secondEvent.Targets.Servers = []string{"server-002", "server-001"}
	secondEvent.Targets.Tags = []string{"web", "production"}
	secondEvent.Ports = []uint16{443, 22}

	first, err := CalculateFingerprint(firstEvent)
	if err != nil {
		t.Fatal(err)
	}

	second, err := CalculateFingerprint(secondEvent)
	if err != nil {
		t.Fatal(err)
	}

	if first != second {
		t.Fatal("reordered event fields produced different fingerprints")
	}
}

func TestCalculateFingerprintDetectsChanges(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*domain.AccessEvent)
	}{
		{
			name: "source IP",
			modify: func(e *domain.AccessEvent) {
				e.SourceIP = netip.MustParseAddr("203.0.113.20")
			},
		},
		{
			name: "protocol",
			modify: func(e *domain.AccessEvent) {
				e.Protocol = domain.ProtocolUDP
			},
		},
		{
			name: "ports",
			modify: func(e *domain.AccessEvent) {
				e.Ports = []uint16{22, 8443}
			},
		},
		{
			name: "duration",
			modify: func(e *domain.AccessEvent) {
				e.Duration += time.Minute
			},
		},
		{
			name: "server target",
			modify: func(e *domain.AccessEvent) {
				e.Targets.Servers = []string{"server-002"}
			},
		},
		{
			name: "event ID",
			modify: func(e *domain.AccessEvent) {
				e.ID = "000002"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := validAccessEvent()
			modified := validAccessEvent()

			tt.modify(&modified)

			first, err := CalculateFingerprint(original)
			if err != nil {
				t.Fatal(err)
			}

			second, err := CalculateFingerprint(modified)
			if err != nil {
				t.Fatal(err)
			}

			if first == second {
				t.Fatal("modified event produced the same fingerprint")
			}
		})
	}
}
