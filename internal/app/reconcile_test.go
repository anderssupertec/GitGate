package app

import (
	"context"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestReconcileGrants(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	saveExpiryTestGrant(t, store, now.Add(-time.Minute))

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	expiredIdentity := grants[0].Identity

	activeGrant := grants[0]
	activeGrant.Identity.EventID = "000002"
	activeGrant.ExpiresAt = now.Add(time.Hour)

	if err := store.SaveGrant(context.Background(), activeGrant); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}

	fw := &mockFirewall{}

	err = ReconcileGrants(context.Background(), store, fw, now)
	if err != nil {
		t.Fatalf("ReconcileGrants() error = %v", err)
	}

	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}

	if len(fw.allowed) != 2 {
		t.Errorf("Allow calls = %d, want 2", len(fw.allowed))
	}

	grants, err = store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	statuses := make(map[string]domain.GrantStatus, len(grants))
	for _, grant := range grants {
		statuses[grant.Identity.EventID] = grant.Status
	}

	if statuses[expiredIdentity.EventID] != domain.GrantStatusExpired {
		t.Errorf("First grant status = %q, want %q",
			statuses[expiredIdentity.EventID], domain.GrantStatusExpired)
	}

	if statuses["000002"] != domain.GrantStatusActive {
		t.Errorf("Second grant status = %q, want %q",
			statuses["000002"], domain.GrantStatusActive)
	}
}
