package app

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/access"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/state"
)

const testServerUUID = "550e8400-e29b-41d4-a716-446655440001"

func TestAcceptAndStoreGrant(t *testing.T) {
	store, err := state.OpenJSONStore(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenJSONStore() error = %v", err)
	}
	defer store.Close()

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
			ID:     testServerUUID,
			Status: domain.ServerStatusActive,
		},
	}

	firstSeenAt := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	grant, err := AcceptAndStoreGrant(
		context.Background(),
		store,
		identity,
		event,
		servers,
		firstSeenAt,
	)
	if err != nil {
		t.Fatalf("AcceptAndStoreGrant() error = %v", err)
	}

	if grant.Identity != identity {
		t.Errorf("Identity = %+v, want %+v", grant.Identity, identity)
	}

	if want := firstSeenAt.Add(time.Hour); !grant.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", grant.ExpiresAt, want)
	}

	stored, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(stored) != 1 {
		t.Fatalf("stored grants count = %d, want 1", len(stored))
	}
}

func TestAcceptAndStoreGrantRejectsDuplicate(t *testing.T) {
	store, err := state.OpenJSONStore(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenJSONStore() error = %v", err)
	}
	defer store.Close()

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
			ID:     testServerUUID,
			Status: domain.ServerStatusActive,
		},
	}

	firstSeenAt := time.Now()

	_, err = AcceptAndStoreGrant(
		context.Background(),
		store,
		identity,
		event,
		servers,
		firstSeenAt,
	)
	if err != nil {
		t.Fatalf("first AcceptAndStoreGrant() error = %v", err)
	}

	_, err = AcceptAndStoreGrant(
		context.Background(),
		store,
		identity,
		event,
		servers,
		firstSeenAt.Add(30*time.Minute),
	)

	if !errors.Is(err, access.ErrDuplicateGrant) {
		t.Fatalf("error = %v, want ErrDuplicateGrant", err)
	}

	stored, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(stored) != 1 {
		t.Errorf("stored grants count = %d, want 1", len(stored))
	}
}

func TestAcceptAndStoreGrantRejectsModifiedEvent(t *testing.T) {
	store, err := state.OpenJSONStore(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenJSONStore() error = %v", err)
	}
	defer store.Close()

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
			ID:     testServerUUID,
			Status: domain.ServerStatusActive,
		},
	}

	_, err = AcceptAndStoreGrant(
		context.Background(),
		store,
		identity,
		event,
		servers,
		time.Now(),
	)
	if err != nil {
		t.Fatalf("first AcceptAndStoreGrant() error = %v", err)
	}

	event.Ports = []uint16{8443}

	_, err = AcceptAndStoreGrant(
		context.Background(),
		store,
		identity,
		event,
		servers,
		time.Now(),
	)

	if !errors.Is(err, access.ErrEventIntegrityViolation) {
		t.Fatalf("error = %v, want ErrEventIntegrityViolation", err)
	}
}
