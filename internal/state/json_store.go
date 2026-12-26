package state

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	recordGrant  = "grant"
	recordStatus = "status"
)

// ledgerRecord represents one append-only ledger operation.
type ledgerRecord struct {
	Type     string                `json:"type"`
	Grant    *domain.Grant         `json:"grant,omitempty"`
	Identity *domain.EventIdentity `json:"identity,omitempty"`
	Status   domain.GrantStatus    `json:"status,omitempty"`
}

// JSONStore implements StateStore using an append-only JSON Lines file.
type JSONStore struct {
	mu     sync.Mutex
	file   *os.File
	grants map[domain.EventIdentity]domain.Grant
	closed bool
	failed bool
}

// OpenJSONStore opens or creates a JSON Lines ledger.
func OpenJSONStore(path string) (*JSONStore, error) {
	if path == "" {
		return nil, errors.New("ledger path is required")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create ledger directory: %w", err)
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}

	store := &JSONStore{
		file:   file,
		grants: make(map[domain.EventIdentity]domain.Grant),
	}

	if err := store.load(); err != nil {
		file.Close()
		return nil, err
	}

	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		file.Close()
		return nil, fmt.Errorf("seek to ledger end: %w", err)
	}

	return store, nil
}

// LoadGrants returns all grants stored in the ledger.
func (s *JSONStore) LoadGrants(ctx context.Context) ([]domain.Grant, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return nil, err
	}

	result := make([]domain.Grant, 0, len(s.grants))

	for _, grant := range s.grants {
		grant.Resources = append([]domain.Resource(nil), grant.Resources...)
		result = append(result, grant)
	}

	return result, nil
}

// SaveGrant appends a newly accepted grant to the ledger.
// An existing grant is never overwritten.
func (s *JSONStore) SaveGrant(ctx context.Context, grant domain.Grant) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return err
	}

	if grant.Identity.UserFile == "" || grant.Identity.EventID == "" {
		return errors.New("grant identity is required")
	}

	if !isValidGrantStatus(grant.Status) {
		return fmt.Errorf("invalid grant status %q", grant.Status)
	}

	if existing, ok := s.grants[grant.Identity]; ok {
		if existing.Fingerprint == grant.Fingerprint {
			return nil
		}

		return errors.New("grant identity already exists with a different fingerprint")
	}

	record := ledgerRecord{
		Type:  recordGrant,
		Grant: &grant,
	}

	if err := s.appendRecord(record); err != nil {
		return err
	}

	grant.Resources = append([]domain.Resource(nil), grant.Resources...)
	s.grants[grant.Identity] = grant

	return nil
}

// UpdateGrantStatus appends a status change without modifying grant data.
func (s *JSONStore) UpdateGrantStatus(
	ctx context.Context,
	identity domain.EventIdentity,
	status domain.GrantStatus,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkOpen(); err != nil {
		return err
	}

	if !isValidGrantStatus(status) {
		return fmt.Errorf("invalid grant status %q", status)
	}

	grant, ok := s.grants[identity]
	if !ok {
		return errors.New("grant not found")
	}

	if grant.Status == status {
		return nil
	}

	record := ledgerRecord{
		Type:     recordStatus,
		Identity: &identity,
		Status:   status,
	}

	if err := s.appendRecord(record); err != nil {
		return err
	}

	grant.Status = status
	s.grants[identity] = grant

	return nil
}

// Close closes the ledger file.
func (s *JSONStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	return s.file.Close()
}

func (s *JSONStore) checkOpen() error {
	if s.closed {
		return errors.New("ledger is closed")
	}

	if s.failed {
		return errors.New("ledger is in a failed state")
	}

	return nil
}

func (s *JSONStore) appendRecord(record ledgerRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode ledger record: %w", err)
	}

	data = append(data, '\n')

	for len(data) > 0 {
		n, err := s.file.Write(data)
		if err != nil {
			s.failed = true
			return fmt.Errorf("write ledger record: %w", err)
		}

		if n == 0 {
			s.failed = true
			return errors.New("write ledger record: no data written")
		}

		data = data[n:]
	}

	if err := s.file.Sync(); err != nil {
		s.failed = true
		return fmt.Errorf("sync ledger: %w", err)
	}

	return nil
}

func (s *JSONStore) load() error {
	reader := bufio.NewReader(s.file)
	var offset int64

	for {
		line, err := reader.ReadBytes('\n')

		if err == io.EOF {
			if len(line) > 0 {
				if truncateErr := s.file.Truncate(offset); truncateErr != nil {
					return fmt.Errorf("truncate incomplete ledger record: %w", truncateErr)
				}

				if syncErr := s.file.Sync(); syncErr != nil {
					return fmt.Errorf("sync repaired ledger: %w", syncErr)
				}
			}
			break
		}

		if err != nil {
			return fmt.Errorf("read ledger: %w", err)
		}

		offset += int64(len(line))

		var record ledgerRecord
		if err := json.Unmarshal(line[:len(line)-1], &record); err != nil {
			return fmt.Errorf("decode ledger record at offset %d: %w", offset, err)
		}

		if err := s.applyRecord(record); err != nil {
			return fmt.Errorf("apply ledger record at offset %d: %w", offset, err)
		}
	}

	return nil
}

func (s *JSONStore) applyRecord(record ledgerRecord) error {
	switch record.Type {
	case recordGrant:
		if record.Grant == nil {
			return errors.New("grant record has no grant")
		}

		grant := *record.Grant

		if grant.Identity.UserFile == "" || grant.Identity.EventID == "" {
			return errors.New("grant identity is required")
		}

		if !isValidGrantStatus(grant.Status) {
			return fmt.Errorf("invalid grant status %q", grant.Status)
		}

		if existing, ok := s.grants[grant.Identity]; ok {
			if existing.Fingerprint == grant.Fingerprint {
				return nil
			}

			return errors.New("duplicate grant identity with different fingerprint")
		}

		s.grants[grant.Identity] = grant
		return nil

	case recordStatus:
		if record.Identity == nil {
			return errors.New("status record has no identity")
		}

		if !isValidGrantStatus(record.Status) {
			return fmt.Errorf("invalid grant status %q", record.Status)
		}

		grant, ok := s.grants[*record.Identity]
		if !ok {
			return errors.New("status record references an unknown grant")
		}

		grant.Status = record.Status
		s.grants[*record.Identity] = grant
		return nil

	default:
		return fmt.Errorf("unknown ledger record type: %q", record.Type)
	}
}

func isValidGrantStatus(status domain.GrantStatus) bool {
	switch status {
	case domain.GrantStatusAccepted,
		domain.GrantStatusPendingFirewall,
		domain.GrantStatusActive,
		domain.GrantStatusExpired,
		domain.GrantStatusFirewallError,
		domain.GrantStatusRevocationPending,
		domain.GrantStatusRevoked:
		return true
	default:
		return false
	}
}
