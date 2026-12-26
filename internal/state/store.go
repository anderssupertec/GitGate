package state

import (
	"context"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// StateStore defines persistent storage operations for accepted grants.
type StateStore interface {
	// LoadGrants returns all grants stored in the local ledger.
	LoadGrants(ctx context.Context) ([]domain.Grant, error)

	// SaveGrant persists a newly accepted grant.
	// Existing grants must never be overwritten.
	SaveGrant(ctx context.Context, grant domain.Grant) error

	// UpdateGrantStatus changes only the processing status of an existing grant.
	UpdateGrantStatus(ctx context.Context, identity domain.EventIdentity, status domain.GrantStatus) error

	// Close releases storage resources.
	Close() error
}
