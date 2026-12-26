package state

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func testGrant() domain.Grant {
	return domain.Grant{
		Identity: domain.EventIdentity{
			UserFile: "users/alice.json",
			EventID:  "000001",
		},
		Fingerprint: [32]byte{1, 2, 3},
		FirstSeenAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		ExpiresAt:   time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC),
		Resources: []domain.Resource{
			{
				ServerID:        "server-001",
				SourceIP:        mustParseIP("203.0.113.10"),
				Protocol:        domain.ProtocolTCP,
				DestinationPort: 443,
			},
		},
		Status: domain.GrantStatusAccepted,
	}
}

func mustParseIP(value string) netip.Addr {
	return netip.MustParseAddr(value)
}

func TestJSONStoreSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()
	grant := testGrant()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants, want 1", len(grants))
	}

	got := grants[0]

	if got.Identity != grant.Identity {
		t.Errorf("identity = %+v, want %+v", got.Identity, grant.Identity)
	}

	if got.Fingerprint != grant.Fingerprint {
		t.Errorf("fingerprint mismatch")
	}

	if !got.FirstSeenAt.Equal(grant.FirstSeenAt) {
		t.Errorf("first seen time mismatch")
	}

	if !got.ExpiresAt.Equal(grant.ExpiresAt) {
		t.Errorf("expiration time mismatch")
	}

	if len(got.Resources) != 1 || got.Resources[0] != grant.Resources[0] {
		t.Errorf("resources mismatch")
	}
}

func TestJSONStoreUpdateGrantStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()

	if err := store.SaveGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateGrantStatus(
		ctx,
		grant.Identity,
		domain.GrantStatusActive,
	); err != nil {
		t.Fatal(err)
	}

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if grants[0].Status != domain.GrantStatusActive {
		t.Errorf("status = %q, want %q",
			grants[0].Status,
			domain.GrantStatusActive,
		)
	}

	if grants[0].Fingerprint != grant.Fingerprint {
		t.Error("fingerprint changed after status update")
	}

	if !grants[0].ExpiresAt.Equal(grant.ExpiresAt) {
		t.Error("expiration time changed after status update")
	}
}

func TestJSONStoreRejectsDifferentFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()

	if err := store.SaveGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}

	grant.Fingerprint = [32]byte{9, 8, 7}

	if err := store.SaveGrant(ctx, grant); err == nil {
		t.Fatal("expected duplicate identity error")
	}
}

func TestJSONStoreRejectsInvalidGrantStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()
	grant.Status = "unknown"

	if err := store.SaveGrant(ctx, grant); err == nil {
		t.Fatal("expected invalid grant status error")
	}

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 0 {
		t.Fatalf("got %d grants after rejected save, want 0", len(grants))
	}
}

func TestJSONStoreRejectsInvalidStatusUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()

	if err := store.SaveGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateGrantStatus(ctx, grant.Identity, "unknown"); err == nil {
		t.Fatal("expected invalid grant status error")
	}

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants, want 1", len(grants))
	}

	if grants[0].Status != domain.GrantStatusAccepted {
		t.Errorf("status = %q, want %q", grants[0].Status, domain.GrantStatusAccepted)
	}
}

func TestJSONStoreRecoversIncompleteFinalRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := file.WriteString(`{"type":"grant"`); err != nil {
		file.Close()
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 0 {
		t.Errorf("got %d grants, want 0", len(grants))
	}
}

func TestJSONStoreRejectsCorruptCompleteRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")

	if err := os.WriteFile(path, []byte("{invalid}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	store, err := OpenJSONStore(path)
	if err == nil {
		store.Close()
		t.Fatal("expected error for corrupt complete record")
	}
}

func TestJSONStorePersistsStatusAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	ctx := context.Background()
	grant := testGrant()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateGrantStatus(
		ctx,
		grant.Identity,
		domain.GrantStatusActive,
	); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants, want 1", len(grants))
	}

	if grants[0].Status != domain.GrantStatusActive {
		t.Errorf("status after restart = %q, want %q",
			grants[0].Status,
			domain.GrantStatusActive,
		)
	}

	if grants[0].Identity != grant.Identity {
		t.Error("grant identity changed after restart")
	}

	if grants[0].Fingerprint != grant.Fingerprint {
		t.Error("grant fingerprint changed after restart")
	}

	if !grants[0].ExpiresAt.Equal(grant.ExpiresAt) {
		t.Error("grant expiration changed after restart")
	}
}
