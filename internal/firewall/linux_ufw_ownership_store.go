package firewall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const (
	ufwOwnershipRecordCreate = "create"
	ufwOwnershipRecordState  = "state"
	ufwOwnershipRecordRemove = "remove"
)

type ufwOwnershipJournalRecord struct {
	Type   string              `json:"type"`
	Record *UFWOwnershipRecord `json:"record,omitempty"`
	ID     string              `json:"id,omitempty"`
	State  string              `json:"state,omitempty"`
}

// UFWOwnershipStore persists the local origin of GitGate-managed UFW rules.
type UFWOwnershipStore struct {
	mu      sync.Mutex
	file    *os.File
	records map[string]UFWOwnershipRecord
	closed  bool
	failed  bool
}

// OpenUFWOwnershipStore opens or creates the ownership journal.
func OpenUFWOwnershipStore(path string) (*UFWOwnershipStore, error) {
	if path == "" {
		return nil, errors.New("UFW ownership store path is required")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create UFW ownership directory: %w", err)
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open UFW ownership store: %w", err)
	}

	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, fmt.Errorf("secure UFW ownership store: %w", err)
	}

	store := &UFWOwnershipStore{
		file:    file,
		records: make(map[string]UFWOwnershipRecord),
	}

	if err := store.load(); err != nil {
		file.Close()
		return nil, err
	}

	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		file.Close()
		return nil, fmt.Errorf("seek UFW ownership store: %w", err)
	}

	return store, nil
}

// SavePending persists an ownership intent before a firewall mutation.
func (s *UFWOwnershipStore) SavePending(
	ctx context.Context,
	record UFWOwnershipRecord,
) error {
	if err := checkUFWOwnershipContext(ctx); err != nil {
		return err
	}

	if err := record.Validate(); err != nil {
		return fmt.Errorf("invalid UFW ownership record: %w", err)
	}

	if record.State != UFWOwnershipPending {
		return errors.New("new UFW ownership record must be pending")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return err
	}

	if _, exists := s.records[record.ID]; exists {
		return errors.New("UFW ownership ID already exists")
	}

	journalRecord := ufwOwnershipJournalRecord{
		Type:   ufwOwnershipRecordCreate,
		Record: &record,
	}

	if err := s.appendRecord(journalRecord); err != nil {
		return err
	}

	s.records[record.ID] = record
	return nil
}

// Activate confirms ownership after the firewall rule was added and inspected.
func (s *UFWOwnershipStore) Activate(
	ctx context.Context,
	id string,
) error {
	if err := checkUFWOwnershipContext(ctx); err != nil {
		return err
	}

	if !isValidUFWOwnershipID(id) {
		return errors.New("invalid UFW ownership ID")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return err
	}

	record, exists := s.records[id]
	if !exists {
		return errors.New("UFW ownership record not found")
	}

	if record.State == UFWOwnershipActive {
		return nil
	}

	if record.State != UFWOwnershipPending {
		return fmt.Errorf(
			"cannot activate UFW ownership record in state %q",
			record.State,
		)
	}

	journalRecord := ufwOwnershipJournalRecord{
		Type:  ufwOwnershipRecordState,
		ID:    id,
		State: UFWOwnershipActive,
	}

	if err := s.appendRecord(journalRecord); err != nil {
		return err
	}

	record.State = UFWOwnershipActive
	s.records[id] = record
	return nil
}

// Load returns all current ownership records in deterministic ID order.
func (s *UFWOwnershipStore) Load(
	ctx context.Context,
) ([]UFWOwnershipRecord, error) {
	if err := checkUFWOwnershipContext(ctx); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return nil, err
	}

	result := make([]UFWOwnershipRecord, 0, len(s.records))
	for _, record := range s.records {
		result = append(result, record)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result, nil
}

// Remove removes an active ownership record after confirmed firewall deletion.
func (s *UFWOwnershipStore) Remove(
	ctx context.Context,
	id string,
) error {
	if err := checkUFWOwnershipContext(ctx); err != nil {
		return err
	}

	if !isValidUFWOwnershipID(id) {
		return errors.New("invalid UFW ownership ID")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return err
	}

	record, exists := s.records[id]
	if !exists {
		return errors.New("UFW ownership record not found")
	}

	if record.State != UFWOwnershipActive {
		return fmt.Errorf(
			"cannot remove UFW ownership record in state %q",
			record.State,
		)
	}

	journalRecord := ufwOwnershipJournalRecord{
		Type: ufwOwnershipRecordRemove,
		ID:   id,
	}

	if err := s.appendRecord(journalRecord); err != nil {
		return err
	}

	delete(s.records, id)
	return nil
}

// Close closes the ownership journal.
func (s *UFWOwnershipStore) Close() error {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	return s.file.Close()
}

func checkUFWOwnershipContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("context is required")
	}

	return ctx.Err()
}

func (s *UFWOwnershipStore) checkOpen() error {
	if s == nil || s.file == nil {
		return errors.New("UFW ownership store is not initialized")
	}

	if s.closed {
		return errors.New("UFW ownership store is closed")
	}

	if s.failed {
		return errors.New("UFW ownership store is in a failed state")
	}

	return nil
}

func (s *UFWOwnershipStore) appendRecord(
	record ufwOwnershipJournalRecord,
) error {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode UFW ownership record: %w", err)
	}

	data = append(data, '\n')

	for len(data) > 0 {
		n, err := s.file.Write(data)
		if err != nil {
			s.failed = true
			return fmt.Errorf("write UFW ownership record: %w", err)
		}

		if n == 0 {
			s.failed = true
			return errors.New("write UFW ownership record: no data written")
		}

		data = data[n:]
	}

	if err := s.file.Sync(); err != nil {
		s.failed = true
		return fmt.Errorf("sync UFW ownership store: %w", err)
	}

	return nil
}

func (s *UFWOwnershipStore) load() error {
	reader := bufio.NewReader(s.file)
	var offset int64

	for {
		line, err := reader.ReadBytes('\n')

		if err == io.EOF {
			if len(line) > 0 {
				if truncateErr := s.file.Truncate(offset); truncateErr != nil {
					return fmt.Errorf(
						"truncate incomplete UFW ownership record: %w",
						truncateErr,
					)
				}

				if syncErr := s.file.Sync(); syncErr != nil {
					return fmt.Errorf(
						"sync repaired UFW ownership store: %w",
						syncErr,
					)
				}
			}
			break
		}

		if err != nil {
			return fmt.Errorf("read UFW ownership store: %w", err)
		}

		offset += int64(len(line))

		var record ufwOwnershipJournalRecord
		if err := json.Unmarshal(line[:len(line)-1], &record); err != nil {
			return fmt.Errorf(
				"decode UFW ownership record at offset %d: %w",
				offset,
				err,
			)
		}

		if err := s.applyRecord(record); err != nil {
			return fmt.Errorf(
				"apply UFW ownership record at offset %d: %w",
				offset,
				err,
			)
		}
	}

	return nil
}

func (s *UFWOwnershipStore) applyRecord(
	journalRecord ufwOwnershipJournalRecord,
) error {
	switch journalRecord.Type {
	case ufwOwnershipRecordCreate:
		if journalRecord.Record == nil {
			return errors.New("create record has no ownership record")
		}

		record := *journalRecord.Record

		if err := record.Validate(); err != nil {
			return fmt.Errorf("invalid ownership record: %w", err)
		}

		if record.State != UFWOwnershipPending {
			return errors.New("created ownership record must be pending")
		}

		if _, exists := s.records[record.ID]; exists {
			return errors.New("duplicate UFW ownership ID")
		}

		s.records[record.ID] = record
		return nil

	case ufwOwnershipRecordState:
		if !isValidUFWOwnershipID(journalRecord.ID) {
			return errors.New("invalid ownership ID in state record")
		}

		if journalRecord.State != UFWOwnershipActive {
			return fmt.Errorf(
				"invalid ownership state transition to %q",
				journalRecord.State,
			)
		}

		record, exists := s.records[journalRecord.ID]
		if !exists {
			return errors.New("state record references unknown ownership ID")
		}

		if record.State != UFWOwnershipPending {
			return fmt.Errorf(
				"cannot activate ownership record in state %q",
				record.State,
			)
		}

		record.State = UFWOwnershipActive
		s.records[record.ID] = record
		return nil

	case ufwOwnershipRecordRemove:
		if !isValidUFWOwnershipID(journalRecord.ID) {
			return errors.New("invalid ownership ID in remove record")
		}

		record, exists := s.records[journalRecord.ID]
		if !exists {
			return errors.New("remove record references unknown ownership ID")
		}

		if record.State != UFWOwnershipActive {
			return fmt.Errorf(
				"cannot remove ownership record in state %q",
				record.State,
			)
		}

		delete(s.records, journalRecord.ID)
		return nil

	default:
		return fmt.Errorf(
			"unknown UFW ownership journal operation %q",
			journalRecord.Type,
		)
	}
}
