package app

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestPollerAppliesGlobalMaxTTL(t *testing.T) {
	poller, _, client := newPollerTest(t)

	poller.GlobalMaxTTL = 30 * time.Minute

	client.events["access/alice.yaml"] = []domain.AccessEvent{
		{
			ID: "000001",
			Targets: domain.TargetSelector{
				Servers: []string{"server-001"},
			},
			SourceIP: netip.MustParseAddr("203.0.113.10"),
			Protocol: domain.ProtocolTCP,
			Ports:    []uint16{443},
			Duration: 2 * time.Hour,
		},
	}

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("PollOnce() error = %v", err)
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 1 {
		t.Fatalf("grants count = %d, want 1", len(grants))
	}

	if want := now.Add(30 * time.Minute); !grants[0].ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grants[0].ExpiresAt, want)
	}
}

func TestPollerRejectsMissingGlobalMaxTTL(t *testing.T) {
	poller, fw, _ := newPollerTest(t)
	poller.GlobalMaxTTL = 0

	err := poller.PollOnce(
		context.Background(),
		time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	)
	if err == nil {
		t.Fatal("PollOnce() error = nil, want missing global TTL error")
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}
}
