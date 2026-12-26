package state

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestJSONStoreSaveGrantCopiesResources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()
	originalResource := grant.Resources[0]

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	// Mutating the caller's slice must not mutate the stored grant.
	grant.Resources[0].DestinationPort = 8080

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants, want 1", len(grants))
	}

	if grants[0].Resources[0] != originalResource {
		t.Errorf(
			"stored resource = %+v, want %+v",
			grants[0].Resources[0],
			originalResource,
		)
	}
}

func TestJSONStoreLoadGrantsCopiesResources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()
	originalResource := grant.Resources[0]

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	firstLoad, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	firstLoad[0].Resources[0].DestinationPort = 8080

	secondLoad, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if secondLoad[0].Resources[0] != originalResource {
		t.Errorf(
			"stored resource after caller mutation = %+v, want %+v",
			secondLoad[0].Resources[0],
			originalResource,
		)
	}
}

func TestJSONStoreSaveGrantIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	grant := testGrant()

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if got := countLedgerRecords(data); got != 1 {
		t.Errorf("ledger record count = %d, want 1", got)
	}
}

func TestJSONStoreUpdateSameStatusIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	grant := testGrant()

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	if err := store.UpdateGrantStatus(
		context.Background(),
		grant.Identity,
		grant.Status,
	); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if got := countLedgerRecords(data); got != 1 {
		t.Errorf("ledger record count = %d, want 1", got)
	}
}

func TestJSONStoreOperationsAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	grant := testGrant()

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}

	if _, err := store.LoadGrants(context.Background()); err == nil {
		t.Error("LoadGrants() after Close() returned nil error")
	}

	if err := store.SaveGrant(context.Background(), testGrant()); err == nil {
		t.Error("SaveGrant() after Close() returned nil error")
	}

	if err := store.UpdateGrantStatus(
		context.Background(),
		grant.Identity,
		grant.Status,
	); err == nil {
		t.Error("UpdateGrantStatus() after Close() returned nil error")
	}
}

func TestJSONStoreCanceledContextDoesNotModifyLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	grant := testGrant()

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := store.LoadGrants(ctx); err == nil {
		t.Error("LoadGrants() with canceled context returned nil error")
	}

	newGrant := testGrant()
	newGrant.Identity.EventID = "000002"

	if err := store.SaveGrant(ctx, newGrant); err == nil {
		t.Error("SaveGrant() with canceled context returned nil error")
	}

	if err := store.UpdateGrantStatus(
		ctx,
		grant.Identity,
		"active",
	); err == nil {
		t.Error("UpdateGrantStatus() with canceled context returned nil error")
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants after canceled operations, want 1", len(grants))
	}

	if grants[0].Identity != grant.Identity {
		t.Errorf(
			"stored identity = %+v, want %+v",
			grants[0].Identity,
			grant.Identity,
		)
	}

	if grants[0].Status != grant.Status {
		t.Errorf("stored status = %q, want %q", grants[0].Status, grant.Status)
	}
}

func TestJSONStoreRecoversIncompleteFinalRecordAndPreservesPreviousRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	grant := testGrant()

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	originalData, err := os.ReadFile(path)
	if err != nil {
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

	repairedData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if string(repairedData) != string(originalData) {
		t.Errorf(
			"repaired ledger = %q, want original ledger %q",
			repairedData,
			originalData,
		)
	}

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants after recovery, want 1", len(grants))
	}

	if grants[0].Identity != grant.Identity {
		t.Errorf(
			"recovered identity = %+v, want %+v",
			grants[0].Identity,
			grant.Identity,
		)
	}
}

func countLedgerRecords(data []byte) int {
	count := 0

	for _, value := range data {
		if value == '\n' {
			count++
		}
	}

	return count
}
