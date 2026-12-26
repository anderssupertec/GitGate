package github

import "context"

// Client creates immutable snapshots of the control repository.
// Each polling cycle must use one snapshot for all repository reads.
type Client interface {
	BeginSnapshot(ctx context.Context) (Snapshot, error)
}
