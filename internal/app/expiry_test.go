package app

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/state"
)

type mockFirewall struct {
	denied      []domain.Resource
	allowed     []domain.Resource
	failOn      int
	allowFailOn int
}

func (m *mockFirewall) Allow(ctx context.Context, resource domain.Resource) error {
	m.allowed = append(m.allowed, resource)
	if m.allowFailOn > 0 && len(m.allowed) == m.allowFailOn {
		return errors.New("simulated firewall allow failure")
	}
	return nil
}

func (m *mockFirewall) Deny(ctx context.Context, resource domain.Resource) error {
	m.denied = append(m.denied, resource)
	if m.failOn > 0 && len(m.denied) == m.failOn {
		return errors.New("simulated firewall failure")
	}
	return nil
}

func openExpiryTestStore(t *testing.T) *state.JSONStore {
	t.Helper()

	store, err := state.OpenJSONStore(t.TempDir() + "/ledger.jsonl")
	if err != nil {
		t.Fatalf("OpenJSONStore() error = %v", err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	return store
}

func saveExpiryTestGrant(t *testing.T, store *state.JSONStore, expiresAt time.Time) {
	t.Helper()

	grant := domain.Grant{
		Identity: domain.EventIdentity{
			UserFile: "users/alice.json",
			EventID:  "000001",
		},
		FirstSeenAt: expiresAt.Add(-time.Hour),
		ExpiresAt:   expiresAt,
		Resources: []domain.Resource{
			{
				ServerID:        "server-1",
				SourceIP:        mustParseExpiryTestIP(t, "192.0.2.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 22,
			},
			{
				ServerID:        "server-1",
				SourceIP:        mustParseExpiryTestIP(t, "192.0.2.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 443,
			},
		},
		Status: domain.GrantStatusActive,
	}

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}
}

func mustParseExpiryTestIP(t *testing.T, value string) netip.Addr {
	t.Helper()

	ip, err := netip.ParseAddr(value)
	if err != nil {
		t.Fatalf("ParseAddr(%q) error = %v", value, err)
	}

	return ip
}

func TestExpireGrants(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(-time.Minute))

	fw := &mockFirewall{}

	err := ExpireGrants(context.Background(), store, fw, now)
	if err != nil {
		t.Fatalf("ExpireGrants() error = %v", err)
	}

	if len(fw.denied) != 2 {
		t.Errorf("Deny calls = %d, want 2", len(fw.denied))
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 1 {
		t.Fatalf("LoadGrants() returned %d grants, want 1", len(grants))
	}

	if grants[0].Status != domain.GrantStatusExpired {
		t.Errorf("Status = %q, want %q", grants[0].Status, domain.GrantStatusExpired)
	}
}

func TestExpireGrantsSkipsActiveGrant(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(time.Hour))

	fw := &mockFirewall{}

	err := ExpireGrants(context.Background(), store, fw, now)
	if err != nil {
		t.Fatalf("ExpireGrants() error = %v", err)
	}

	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}
}

func TestExpireGrantsHandlesFirewallError(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(-time.Minute))

	fw := &mockFirewall{failOn: 2}

	err := ExpireGrants(context.Background(), store, fw, now)
	if err == nil {
		t.Fatal("expected firewall error")
	}

	grants, loadErr := store.LoadGrants(context.Background())
	if loadErr != nil {
		t.Fatalf("LoadGrants() error = %v", loadErr)
	}

	if grants[0].Status != domain.GrantStatusFirewallError {
		t.Errorf(
			"Status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusFirewallError,
		)
	}
}

func TestExpireGrantsPreservesResourcesWithAnotherActiveGrant(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	saveExpiryTestGrant(t, store, now.Add(-time.Minute))

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	expiredEventID := grants[0].Identity.EventID

	overlapping := grants[0]
	overlapping.Identity.EventID = "000002"
	overlapping.ExpiresAt = now.Add(time.Hour)

	if err := store.SaveGrant(context.Background(), overlapping); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}

	fw := &mockFirewall{}

	if err := ExpireGrants(context.Background(), store, fw, now); err != nil {
		t.Fatalf("ExpireGrants() error = %v", err)
	}

	if len(fw.denied) != 0 {
		t.Errorf("Deny calls = %d, want 0", len(fw.denied))
	}

	grants, err = store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	statuses := make(map[string]domain.GrantStatus, len(grants))
	for _, grant := range grants {
		statuses[grant.Identity.EventID] = grant.Status
	}

	if statuses[expiredEventID] != domain.GrantStatusExpired {
		t.Errorf(
			"First grant status = %q, want %q",
			statuses[expiredEventID],
			domain.GrantStatusExpired,
		)
	}

	if statuses["000002"] != domain.GrantStatusActive {
		t.Errorf(
			"Second grant status = %q, want %q",
			statuses["000002"],
			domain.GrantStatusActive,
		)
	}
}
