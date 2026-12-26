package access

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestCreateGrant(t *testing.T) {
	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	event := domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Tags: []string{"production"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443, 22},
		Duration: 30 * time.Minute,
	}

	servers := []domain.Server{
		{
			ID:     "server-002",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
		{
			ID:     "server-003",
			Status: domain.ServerStatusDisabled,
			Tags:   []string{"production"},
		},
	}

	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	grant, err := CreateGrant(identity, event, servers, firstSeenAt)
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	if grant.Identity != identity {
		t.Errorf("Identity = %+v, want %+v", grant.Identity, identity)
	}

	if grant.FirstSeenAt != firstSeenAt {
		t.Errorf("FirstSeenAt = %v, want %v", grant.FirstSeenAt, firstSeenAt)
	}

	if want := firstSeenAt.Add(30 * time.Minute); !grant.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grant.ExpiresAt, want)
	}

	if grant.Status != domain.GrantStatusAccepted {
		t.Errorf("Status = %q, want %q", grant.Status, domain.GrantStatusAccepted)
	}

	wantResources := []domain.Resource{
		{
			ServerID:        "server-001",
			SourceIP:        event.SourceIP,
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 22,
		},
		{
			ServerID:        "server-001",
			SourceIP:        event.SourceIP,
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		{
			ServerID:        "server-002",
			SourceIP:        event.SourceIP,
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 22,
		},
		{
			ServerID:        "server-002",
			SourceIP:        event.SourceIP,
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
	}

	if !reflect.DeepEqual(grant.Resources, wantResources) {
		t.Errorf("Resources = %+v, want %+v", grant.Resources, wantResources)
	}
}

func TestCreateGrantRejectsMismatchedEventID(t *testing.T) {
	event := domain.AccessEvent{
		ID: "000002",
		Targets: domain.TargetSelector{
			Servers: []string{"server-001"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443},
		Duration: time.Hour,
	}

	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
		},
	}

	_, err := CreateGrant(identity, event, servers, time.Now())
	if err == nil {
		t.Fatal("expected an error for mismatched event ID")
	}
}

func TestCreateGrantStoresResolvedTargets(t *testing.T) {
	event := domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Tags: []string{"production"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443},
		Duration: time.Hour,
	}

	servers := []domain.Server{
		{
			ID:     "server-001",
			Status: domain.ServerStatusActive,
			Tags:   []string{"production"},
		},
	}

	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	grant, err := CreateGrant(identity, event, servers, time.Now())
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	// Changing the inventory after grant creation must not change its resources.
	servers[0].Tags = []string{"development"}

	if len(grant.Resources) != 1 {
		t.Fatalf("Resources count = %d, want 1", len(grant.Resources))
	}

	if grant.Resources[0].ServerID != "server-001" {
		t.Errorf("ServerID = %q, want server-001", grant.Resources[0].ServerID)
	}
}

func TestCreateGrantRejectsInvalidIdentity(t *testing.T) {
	event := domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Servers: []string{"server-001"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443},
		Duration: time.Hour,
	}

	_, err := CreateGrant(
		domain.EventIdentity{EventID: "000001"},
		event,
		[]domain.Server{
			{ID: "server-001", Status: domain.ServerStatusActive},
		},
		time.Now(),
	)

	if err == nil {
		t.Fatal("expected an error for missing user file")
	}
}
