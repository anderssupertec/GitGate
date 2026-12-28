package repository

import "context"

// Bootstrapper provides the repository operations required by installation.
type Bootstrapper interface {
	ValidateWriteAccess(ctx context.Context) error
	FindRegisteredServerID(
		ctx context.Context,
		serverName string,
	) (string, bool, error)
	BootstrapControlRepository(
		ctx context.Context,
		serverName string,
		serverID string,
	) error
	ValidateReadAccess(ctx context.Context) error
}
