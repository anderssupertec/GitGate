package github

import "github.com/anderssupertec/GitGate/internal/repository"

// Client is kept as an alias for compatibility with existing GitHub code.
type Client = repository.Reader

// Snapshot is kept as an alias for compatibility with existing GitHub code.
type Snapshot = repository.Snapshot
