package repository

import (
	"context"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// Reader provides consistent read access to a control repository.
type Reader interface {
	BeginSnapshot(ctx context.Context) (Snapshot, error)
}

// Snapshot represents a consistent repository view pinned to one commit.
type Snapshot interface {
	CommitSHA() string
	LoadServers(ctx context.Context) ([]domain.Server, error)
	ListAccessFiles(ctx context.Context) ([]string, error)
	LoadAccessEvents(ctx context.Context, userFile string) ([]domain.AccessEvent, error)
}
