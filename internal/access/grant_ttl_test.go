package access

import (
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestCreateGrantWithMaxTTLLimitsExpiration(t *testing.T) {
	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	event := domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Servers: []string{"server-001"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443},
		Duration: 48 * time.Hour,
	}

	servers := []domain.Server{
		{
			Name:   "server-001",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
	}

	maxTTL := 24 * time.Hour

	grant, err := CreateGrantWithMaxTTL(
		domain.EventIdentity{
			UserFile: "access/alice.yaml",
			EventID:  "000001",
		},
		event,
		servers,
		firstSeenAt,
		maxTTL,
	)
	if err != nil {
		t.Fatalf("CreateGrantWithMaxTTL() error = %v", err)
	}

	if want := firstSeenAt.Add(maxTTL); !grant.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grant.ExpiresAt, want)
	}
}

func TestCreateGrantWithMaxTTLDoesNotExtendShorterDuration(t *testing.T) {
	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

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
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
	}

	grant, err := CreateGrantWithMaxTTL(
		domain.EventIdentity{
			UserFile: "access/alice.yaml",
			EventID:  "000001",
		},
		event,
		servers,
		firstSeenAt,
		24*time.Hour,
	)
	if err != nil {
		t.Fatalf("CreateGrantWithMaxTTL() error = %v", err)
	}

	if want := firstSeenAt.Add(time.Hour); !grant.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grant.ExpiresAt, want)
	}
}

func TestCreateGrantWithMaxTTLPreservesOriginalEventFingerprint(t *testing.T) {
	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	event := domain.AccessEvent{
		ID: "000001",
		Targets: domain.TargetSelector{
			Servers: []string{"server-001"},
		},
		SourceIP: netip.MustParseAddr("203.0.113.10"),
		Protocol: domain.ProtocolTCP,
		Ports:    []uint16{443},
		Duration: 48 * time.Hour,
	}

	servers := []domain.Server{
		{
			Name:   "server-001",
			ID:     "550e8400-e29b-41d4-a716-446655440001",
			Status: domain.ServerStatusActive,
		},
	}

	identity := domain.EventIdentity{
		UserFile: "access/alice.yaml",
		EventID:  "000001",
	}

	limited, err := CreateGrantWithMaxTTL(
		identity,
		event,
		servers,
		firstSeenAt,
		24*time.Hour,
	)
	if err != nil {
		t.Fatalf("CreateGrantWithMaxTTL() error = %v", err)
	}

	unlimited, err := CreateGrant(
		identity,
		event,
		servers,
		firstSeenAt,
	)
	if err != nil {
		t.Fatalf("CreateGrant() error = %v", err)
	}

	if limited.Fingerprint != unlimited.Fingerprint {
		t.Fatal("TTL limiting changed the original event fingerprint")
	}
}

func TestCreateGrantWithMaxTTLRejectsInvalidLimit(t *testing.T) {
	_, err := CreateGrantWithMaxTTL(
		domain.EventIdentity{
			UserFile: "access/alice.yaml",
			EventID:  "000001",
		},
		domain.AccessEvent{
			ID:       "000001",
			SourceIP: netip.MustParseAddr("203.0.113.10"),
			Protocol: domain.ProtocolTCP,
			Ports:    []uint16{443},
			Duration: time.Hour,
			Targets: domain.TargetSelector{
				Servers: []string{"server-001"},
			},
		},
		[]domain.Server{
			{
				Name:   "server-001",
				ID:     "550e8400-e29b-41d4-a716-446655440001",
				Status: domain.ServerStatusActive,
			},
		},
		time.Now(),
		0,
	)

	if err == nil {
		t.Fatal("CreateGrantWithMaxTTL() error = nil, want invalid TTL error")
	}
}
