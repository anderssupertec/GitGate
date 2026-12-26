package firewall

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const (
	ufwOwnershipCommentPrefix = "GitGate-managed:"
	UFWOwnershipPending       = "pending"
	UFWOwnershipActive        = "active"
)

// UFWOwnershipRecord records the local origin of a managed UFW rule.
type UFWOwnershipRecord struct {
	ID       string
	Resource domain.Resource
	State    string
}

// NewUFWOwnershipRecord creates a new ownership record with a random ID.
func NewUFWOwnershipRecord(
	resource domain.Resource,
) (UFWOwnershipRecord, error) {
	if !validUFWResource(resource) {
		return UFWOwnershipRecord{}, errors.New(
			"invalid resource for UFW ownership",
		)
	}

	id, err := newUFWOwnershipID()
	if err != nil {
		return UFWOwnershipRecord{}, fmt.Errorf(
			"generate UFW ownership ID: %w",
			err,
		)
	}

	return UFWOwnershipRecord{
		ID:       id,
		Resource: resource,
		State:    UFWOwnershipPending,
	}, nil
}

// Comment returns the marker that must be attached to the UFW rule.
func (r UFWOwnershipRecord) Comment() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}

	return ufwOwnershipCommentPrefix + r.ID, nil
}

// Validate checks the ownership record.
func (r UFWOwnershipRecord) Validate() error {
	if !isValidUFWOwnershipID(r.ID) {
		return errors.New("invalid UFW ownership ID")
	}

	if !validUFWResource(r.Resource) {
		return errors.New("invalid UFW ownership resource")
	}

	switch r.State {
	case UFWOwnershipPending, UFWOwnershipActive:
		return nil
	default:
		return fmt.Errorf(
			"invalid UFW ownership state %q",
			r.State,
		)
	}
}

// IsGitGateOwnedBy reports whether this rule exactly matches an active
// local ownership record. A comment by itself never establishes ownership.
func (r UFWRule) IsGitGateOwnedBy(
	record UFWOwnershipRecord,
) bool {
	if err := record.Validate(); err != nil {
		return false
	}

	if record.State != UFWOwnershipActive {
		return false
	}

	comment, err := record.Comment()
	if err != nil {
		return false
	}

	if r.Comment != comment {
		return false
	}

	if r.ClassifyResource(record.Resource) != UFWResourceExactAllow {
		return false
	}

	return r.MatchesResource(record.Resource)
}

func newUFWOwnershipID() (string, error) {
	var data [16]byte

	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}

	return hex.EncodeToString(data[:]), nil
}

func isValidUFWOwnershipID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}

	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16
}
