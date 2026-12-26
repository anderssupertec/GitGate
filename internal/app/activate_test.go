package app

import (
	"context"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestActivateGrants(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(time.Hour))

	fw := &mockFirewall{}

	err := ActivateGrants(context.Background(), store, fw, now)
	if err != nil {
		t.Fatalf("ActivateGrants() error = %v", err)
	}

	if len(fw.allowed) != 2 {
		t.Errorf("Allow calls = %d, want 2", len(fw.allowed))
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusActive {
		t.Errorf(
			"Status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusActive,
		)
	}
}

func TestActivateGrantsSkipsExpiredGrant(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(-time.Minute))

	fw := &mockFirewall{}

	err := ActivateGrants(context.Background(), store, fw, now)
	if err != nil {
		t.Fatalf("ActivateGrants() error = %v", err)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusActive {
		t.Errorf(
			"Status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusActive,
		)
	}
}

func TestActivateGrantsHandlesFirewallError(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(time.Hour))

	fw := &mockFirewall{allowFailOn: 2}

	err := ActivateGrants(context.Background(), store, fw, now)
	if err == nil {
		t.Fatal("expected firewall error")
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusFirewallError {
		t.Errorf(
			"Status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusFirewallError,
		)
	}

	if len(fw.allowed) != 2 {
		t.Errorf("Allow calls = %d, want 2", len(fw.allowed))
	}
}
