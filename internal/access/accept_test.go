package access

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const testServerID = "550e8400-e29b-41d4-a716-446655440001"

func TestAcceptEventCreatesNewGrant(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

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

	servers := []domain.Server{
		{
			Name:   "server-001",
			ID:     testServerID,
			Status: domain.ServerStatusActive,
		},
	}

	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	grant, err := AcceptEvent(nil, identity, event, servers, firstSeenAt)
	if err != nil {
		t.Fatalf("AcceptEvent() error = %v", err)
	}

	if grant.Identity != identity {
		t.Errorf("Identity = %+v, want %+v", grant.Identity, identity)
	}

	if want := firstSeenAt.Add(time.Hour); !grant.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grant.ExpiresAt, want)
	}
}

func TestAcceptEventRejectsDuplicate(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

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

	servers := []domain.Server{
		{
			Name:   "server-001",
			ID:     testServerID,
			Status: domain.ServerStatusActive,
		},
	}

	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	original, err := CreateGrant(identity, event, servers, firstSeenAt)
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	_, err = AcceptEvent(
		[]domain.Grant{original},
		identity,
		event,
		servers,
		firstSeenAt.Add(30*time.Minute),
	)

	if !errors.Is(err, ErrDuplicateGrant) {
		t.Fatalf("error = %v, want ErrDuplicateGrant", err)
	}
}

func TestAcceptEventRejectsModifiedDuplicate(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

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

	servers := []domain.Server{
		{
			Name:   "server-001",
			ID:     testServerID,
			Status: domain.ServerStatusActive,
		},
	}

	original, err := CreateGrant(
		identity,
		event,
		servers,
		time.Now(),
	)
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	event.Ports = []uint16{8443}

	_, err = AcceptEvent(
		[]domain.Grant{original},
		identity,
		event,
		servers,
		time.Now(),
	)

	if !errors.Is(err, ErrEventIntegrityViolation) {
		t.Fatalf("error = %v, want ErrEventIntegrityViolation", err)
	}
}
