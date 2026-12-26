package events

import (
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func validAccessEvent() domain.AccessEvent {
	return domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Servers: []string{"server-001"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{22, 443},
		Duration: 30 * time.Minute,
	}
}

func TestValidateAccessEvent(t *testing.T) {
	event := validAccessEvent()

	if err := ValidateAccessEvent(event); err != nil {
		t.Fatalf("ValidateAccessEvent() error = %v", err)
	}
}

func TestValidateAccessEventRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*domain.AccessEvent)
	}{
		{
			name: "missing event ID",
			modify: func(e *domain.AccessEvent) {
				e.ID = ""
			},
		},
		{
			name: "invalid source IP",
			modify: func(e *domain.AccessEvent) {
				e.SourceIP = netip.Addr{}
			},
		},
		{
			name: "unsupported protocol",
			modify: func(e *domain.AccessEvent) {
				e.Protocol = "icmp"
			},
		},
		{
			name: "empty ports",
			modify: func(e *domain.AccessEvent) {
				e.Ports = nil
			},
		},
		{
			name: "zero port",
			modify: func(e *domain.AccessEvent) {
				e.Ports = []uint16{0}
			},
		},
		{
			name: "zero duration",
			modify: func(e *domain.AccessEvent) {
				e.Duration = 0
			},
		},
		{
			name: "negative duration",
			modify: func(e *domain.AccessEvent) {
				e.Duration = -time.Minute
			},
		},
		{
			name: "missing targets",
			modify: func(e *domain.AccessEvent) {
				e.Targets = domain.TargetSelector{}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := validAccessEvent()
			tt.modify(&event)

			if err := ValidateAccessEvent(event); err == nil {
				t.Fatal("ValidateAccessEvent() expected an error")
			}
		})
	}
}
