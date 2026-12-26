package firewall

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func testUFWOwnershipRecord() UFWOwnershipRecord {
	return UFWOwnershipRecord{
		ID: "0123456789abcdef0123456789abcdef",
		Resource: domain.Resource{
			ServerID:        "11111111-1111-4111-8111-111111111111",
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		State: UFWOwnershipPending,
	}
}

func TestUFWOwnershipStoreSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")
	ctx := context.Background()
	record := testUFWOwnershipRecord()

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SavePending(ctx, record); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	records, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}

	if records[0] != record {
		t.Errorf("record = %+v, want %+v", records[0], record)
	}
}

func TestUFWOwnershipStoreActivateAndPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")
	ctx := context.Background()
	record := testUFWOwnershipRecord()

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SavePending(ctx, record); err != nil {
		t.Fatal(err)
	}

	if err := store.Activate(ctx, record.ID); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	records, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}

	if records[0].State != UFWOwnershipActive {
		t.Errorf(
			"state = %q, want %q",
			records[0].State,
			UFWOwnershipActive,
		)
	}

	if records[0].Resource != record.Resource {
		t.Error("resource changed after activation")
	}
}

func TestUFWOwnershipStoreRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")
	ctx := context.Background()
	record := testUFWOwnershipRecord()

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SavePending(ctx, record); err != nil {
		t.Fatal(err)
	}

	if err := store.Activate(ctx, record.ID); err != nil {
		t.Fatal(err)
	}

	if err := store.Remove(ctx, record.ID); err != nil {
		t.Fatal(err)
	}

	records, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 0 {
		t.Fatalf("got %d records after removal, want 0", len(records))
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	records, err = store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 0 {
		t.Fatalf("got %d records after restart, want 0", len(records))
	}
}

func TestUFWOwnershipStoreRejectsDuplicateID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")
	ctx := context.Background()
	record := testUFWOwnershipRecord()

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.SavePending(ctx, record); err != nil {
		t.Fatal(err)
	}

	if err := store.SavePending(ctx, record); err == nil {
		t.Fatal("expected duplicate ownership ID error")
	}

	records, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}
}

func TestUFWOwnershipStoreRejectsInvalidRecords(t *testing.T) {
	tests := []struct {
		name   string
		record UFWOwnershipRecord
	}{
		{
			name: "active record cannot be created",
			record: UFWOwnershipRecord{
				ID: "0123456789abcdef0123456789abcdef",
				Resource: domain.Resource{
					ServerID:        "11111111-1111-4111-8111-111111111111",
					SourceIP:        netip.MustParseAddr("192.0.2.10"),
					Protocol:        domain.ProtocolTCP,
					DestinationPort: 443,
				},
				State: UFWOwnershipActive,
			},
		},
		{
			name: "invalid resource",
			record: UFWOwnershipRecord{
				ID:    "0123456789abcdef0123456789abcdef",
				State: UFWOwnershipPending,
			},
		},
		{
			name: "invalid ID",
			record: UFWOwnershipRecord{
				ID:    "invalid",
				State: UFWOwnershipPending,
				Resource: domain.Resource{
					ServerID:        "11111111-1111-4111-8111-111111111111",
					SourceIP:        netip.MustParseAddr("192.0.2.10"),
					Protocol:        domain.ProtocolTCP,
					DestinationPort: 443,
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ownership.jsonl")
			store, err := OpenUFWOwnershipStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			if err := store.SavePending(context.Background(), test.record); err == nil {
				t.Fatal("expected validation error")
			}

			records, err := store.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			if len(records) != 0 {
				t.Fatalf("got %d records after rejected save, want 0", len(records))
			}
		})
	}
}

func TestUFWOwnershipStoreRejectsInvalidTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")
	ctx := context.Background()
	record := testUFWOwnershipRecord()

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.Remove(ctx, record.ID); err == nil {
		t.Fatal("expected error when removing unknown record")
	}

	if err := store.Activate(ctx, record.ID); err == nil {
		t.Fatal("expected error when activating unknown record")
	}

	if err := store.SavePending(ctx, record); err != nil {
		t.Fatal(err)
	}

	if err := store.Remove(ctx, record.ID); err == nil {
		t.Fatal("expected error when removing pending record")
	}

	if err := store.Activate(ctx, record.ID); err != nil {
		t.Fatal(err)
	}

	if err := store.Activate(ctx, record.ID); err != nil {
		t.Fatalf("repeated activation should be idempotent: %v", err)
	}

	if err := store.Remove(ctx, record.ID); err != nil {
		t.Fatal(err)
	}

	if err := store.Remove(ctx, record.ID); err == nil {
		t.Fatal("expected error when removing an already removed record")
	}
}

func TestUFWOwnershipStoreRecoversIncompleteFinalRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}

	record := testUFWOwnershipRecord()
	if err := store.SavePending(context.Background(), record); err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := file.WriteString(`{"type":"state"`); err != nil {
		file.Close()
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	records, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}

	if records[0].State != UFWOwnershipPending {
		t.Errorf("state = %q, want pending", records[0].State)
	}
}

func TestUFWOwnershipStoreRejectsCorruptCompleteRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	if err := os.WriteFile(path, []byte("{invalid}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	store, err := OpenUFWOwnershipStore(path)
	if err == nil {
		store.Close()
		t.Fatal("expected error for corrupt complete record")
	}
}

func TestUFWOwnershipStoreRejectsInvalidJournalTransition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	record := testUFWOwnershipRecord()
	journalRecord := ufwOwnershipJournalRecord{
		Type:  ufwOwnershipRecordState,
		ID:    record.ID,
		State: UFWOwnershipActive,
	}

	data, err := json.Marshal(journalRecord)
	if err != nil {
		t.Fatal(err)
	}

	data = append(data, '\n')

	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	store, err := OpenUFWOwnershipStore(path)
	if err == nil {
		store.Close()
		t.Fatal("expected error for state transition without create record")
	}
}

func TestUFWOwnershipStoreRejectsNilContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	record := testUFWOwnershipRecord()

	if err := store.SavePending(nil, record); err == nil {
		t.Fatal("expected nil context error")
	}

	if err := store.Activate(nil, record.ID); err == nil {
		t.Fatal("expected nil context error")
	}

	if _, err := store.Load(nil); err == nil {
		t.Fatal("expected nil context error")
	}

	if err := store.Remove(nil, record.ID); err == nil {
		t.Fatal("expected nil context error")
	}
}

func TestUFWOwnershipStoreRejectsOperationsAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	store, err := OpenUFWOwnershipStore(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	record := testUFWOwnershipRecord()

	if err := store.SavePending(ctx, record); err == nil {
		t.Fatal("expected closed store error")
	}

	if err := store.Activate(ctx, record.ID); err == nil {
		t.Fatal("expected closed store error")
	}

	if _, err := store.Load(ctx); err == nil {
		t.Fatal("expected closed store error")
	}

	if err := store.Remove(ctx, record.ID); err == nil {
		t.Fatal("expected closed store error")
	}
}
