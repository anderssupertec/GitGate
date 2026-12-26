package app

import (
	"context"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestPollerRevokesGrantsWhenServerDisabled(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("initial PollOnce() error = %v", err)
	}

	client.servers[0].Status = domain.ServerStatusDisabled

	fw.allowed = nil
	fw.denied = nil

	if err := poller.PollOnce(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("disabled PollOnce() error = %v", err)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0", len(fw.allowed))
	}

	if len(fw.denied) != 1 {
		t.Errorf("Deny calls = %d, want 1", len(fw.denied))
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if len(grants) != 1 {
		t.Fatalf("grants count = %d, want 1", len(grants))
	}

	if grants[0].Status != domain.GrantStatusRevoked {
		t.Errorf(
			"grant status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevoked,
		)
	}
}

func TestPollerRetriesPendingRevocation(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("initial PollOnce() error = %v", err)
	}

	client.servers[0].Status = domain.ServerStatusDisabled

	fw.failOn = len(fw.denied) + 1

	err := poller.PollOnce(context.Background(), now.Add(time.Minute))
	if err == nil {
		t.Fatal("PollOnce() error = nil, want firewall denial error")
	}

	grants, loadErr := poller.Store.LoadGrants(context.Background())
	if loadErr != nil {
		t.Fatalf("LoadGrants() error = %v", loadErr)
	}

	if grants[0].Status != domain.GrantStatusRevocationPending {
		t.Fatalf(
			"grant status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevocationPending,
		)
	}

	fw.failOn = 0

	if err := poller.PollOnce(context.Background(), now.Add(2*time.Minute)); err != nil {
		t.Fatalf("retry PollOnce() error = %v", err)
	}

	grants, err = poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() after retry error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusRevoked {
		t.Errorf(
			"grant status after retry = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevoked,
		)
	}
}

func TestRevokedGrantIsNotRestoredWhenServerReenabled(t *testing.T) {
	poller, fw, client := newPollerTest(t)

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := poller.PollOnce(context.Background(), now); err != nil {
		t.Fatalf("initial PollOnce() error = %v", err)
	}

	client.servers[0].Status = domain.ServerStatusDisabled

	if err := poller.PollOnce(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("disabled PollOnce() error = %v", err)
	}

	fw.allowed = nil
	fw.denied = nil

	client.servers[0].Status = domain.ServerStatusActive

	if err := poller.PollOnce(context.Background(), now.Add(2*time.Minute)); err != nil {
		t.Fatalf("reenabled PollOnce() error = %v", err)
	}

	if len(fw.allowed) != 0 {
		t.Errorf("Allow calls = %d, want 0 for revoked grant", len(fw.allowed))
	}

	grants, err := poller.Store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusRevoked {
		t.Errorf(
			"grant status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevoked,
		)
	}
}

func TestRevokeServerGrantsDoesNotTouchOtherServers(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Now()

	grant := domain.Grant{
		Identity: domain.EventIdentity{
			UserFile: "access/alice.yaml",
			EventID:  "revocation-test",
		},
		FirstSeenAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Resources: []domain.Resource{
			{
				ServerID:        "server-001",
				SourceIP:        mustParseExpiryTestIP(t, "203.0.113.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 443,
			},
			{
				ServerID:        "server-002",
				SourceIP:        mustParseExpiryTestIP(t, "203.0.113.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 443,
			},
		},
		Status: domain.GrantStatusActive,
	}

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}

	fw := &mockFirewall{}

	if err := RevokeServerGrants(
		context.Background(),
		store,
		fw,
		"server-001",
	); err != nil {
		t.Fatalf("RevokeServerGrants() error = %v", err)
	}

	if len(fw.denied) != 1 {
		t.Fatalf("Deny calls = %d, want 1", len(fw.denied))
	}

	if fw.denied[0].ServerID != "server-001" {
		t.Errorf("denied ServerID = %q, want server-001", fw.denied[0].ServerID)
	}
}

func TestRevokeServerGrantsRejectsMissingDependencies(t *testing.T) {
	if err := RevokeServerGrants(
		context.Background(),
		nil,
		&mockFirewall{},
		"server-001",
	); err == nil {
		t.Fatal("expected missing store error")
	}

	store := openExpiryTestStore(t)

	if err := RevokeServerGrants(
		context.Background(),
		store,
		nil,
		"server-001",
	); err == nil {
		t.Fatal("expected missing firewall error")
	}

	if err := RevokeServerGrants(
		context.Background(),
		store,
		&mockFirewall{},
		"",
	); err == nil {
		t.Fatal("expected missing server ID error")
	}
}

func TestRevokeServerGrantsRetriesAfterFirewallFailure(t *testing.T) {
	store := openExpiryTestStore(t)

	now := time.Now()

	grant := domain.Grant{
		Identity: domain.EventIdentity{
			UserFile: "access/alice.yaml",
			EventID:  "retry-test",
		},
		FirstSeenAt: now,
		ExpiresAt:   now.Add(time.Hour),
		Resources: []domain.Resource{
			{
				ServerID:        "server-001",
				SourceIP:        mustParseExpiryTestIP(t, "203.0.113.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 443,
			},
		},
		Status: domain.GrantStatusActive,
	}

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}

	fw := &mockFirewall{failOn: 1}

	err := RevokeServerGrants(context.Background(), store, fw, "server-001")
	if err == nil {
		t.Fatal("expected firewall failure")
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusRevocationPending {
		t.Fatalf(
			"status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevocationPending,
		)
	}

	fw.failOn = 0

	if err := RevokeServerGrants(context.Background(), store, fw, "server-001"); err != nil {
		t.Fatalf("retry RevokeServerGrants() error = %v", err)
	}

	grants, err = store.LoadGrants(context.Background())
	if err != nil {
		t.Fatalf("LoadGrants() after retry error = %v", err)
	}

	if grants[0].Status != domain.GrantStatusRevoked {
		t.Errorf(
			"status after retry = %q, want %q",
			grants[0].Status,
			domain.GrantStatusRevoked,
		)
	}
}
