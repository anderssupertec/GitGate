package state

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestJSONStoreRejectsInvalidLedgerRecords(t *testing.T) {
	grant := testGrant()

	unknownGrantIdentity := domain.EventIdentity{
		UserFile: "users/unknown.json",
		EventID:  "000099",
	}

	differentFingerprint := grant
	differentFingerprint.Fingerprint = [32]byte{9, 8, 7}

	tests := []struct {
		name    string
		records []ledgerRecord
	}{
		{
			name: "missing grant",
			records: []ledgerRecord{
				{Type: recordGrant},
			},
		},
		{
			name: "missing grant identity",
			records: []ledgerRecord{
				{
					Type:  recordGrant,
					Grant: &domain.Grant{},
				},
			},
		},
		{
			name: "invalid grant status",
			records: []ledgerRecord{
				{
					Type: recordGrant,
					Grant: func() *domain.Grant {
						invalid := grant
						invalid.Status = "unknown"
						return &invalid
					}(),
				},
			},
		},
		{
			name: "duplicate identity with different fingerprint",
			records: []ledgerRecord{
				{
					Type:  recordGrant,
					Grant: &grant,
				},
				{
					Type:  recordGrant,
					Grant: &differentFingerprint,
				},
			},
		},
		{
			name: "missing status identity",
			records: []ledgerRecord{
				{
					Type:   recordStatus,
					Status: domain.GrantStatusActive,
				},
			},
		},
		{
			name: "invalid status",
			records: []ledgerRecord{
				{
					Type:     recordStatus,
					Identity: &grant.Identity,
					Status:   "unknown",
				},
			},
		},
		{
			name: "status references unknown grant",
			records: []ledgerRecord{
				{
					Type:     recordStatus,
					Identity: &unknownGrantIdentity,
					Status:   domain.GrantStatusActive,
				},
			},
		},
		{
			name: "unknown record type",
			records: []ledgerRecord{
				{
					Type: "unknown",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ledger.jsonl")

			writeTestLedger(t, path, tt.records)

			store, err := OpenJSONStore(path)
			if err == nil {
				store.Close()
				t.Fatal("OpenJSONStore() error = nil, want error")
			}
		})
	}
}

func TestJSONStoreAcceptsDuplicateGrantWithSameFingerprintDuringRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	grant := testGrant()

	writeTestLedger(t, path, []ledgerRecord{
		{
			Type:  recordGrant,
			Grant: &grant,
		},
		{
			Type:  recordGrant,
			Grant: &grant,
		},
	})

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatalf("OpenJSONStore() error = %v", err)
	}
	defer store.Close()

	grants, err := store.LoadGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(grants) != 1 {
		t.Fatalf("got %d grants, want 1", len(grants))
	}

	if grants[0].Identity != grant.Identity {
		t.Errorf(
			"identity = %+v, want %+v",
			grants[0].Identity,
			grant.Identity,
		)
	}

	if grants[0].Fingerprint != grant.Fingerprint {
		t.Error("fingerprint mismatch")
	}
}

func TestJSONStoreWriteFailureMarksStoreAsFailed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")

	store, err := OpenJSONStore(path)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a filesystem write failure.
	// The store itself still considers the file open.
	if err := store.file.Close(); err != nil {
		t.Fatal(err)
	}

	err = store.SaveGrant(context.Background(), testGrant())
	if err == nil {
		t.Fatal("SaveGrant() error = nil, want write error")
	}

	if !store.failed {
		t.Fatal("store.failed = false, want true")
	}

	if _, err := store.LoadGrants(context.Background()); err == nil {
		t.Error("LoadGrants() after write failure returned nil error")
	}
}

func writeTestLedger(t *testing.T, path string, records []ledgerRecord) {
	t.Helper()

	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, record := range records {
		data, err := json.Marshal(record)
		if err != nil {
			file.Close()
			t.Fatal(err)
		}

		if _, err := file.Write(append(data, '\n')); err != nil {
			file.Close()
			t.Fatal(err)
		}
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
