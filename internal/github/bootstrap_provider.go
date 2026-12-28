package github

import (
	"context"

	"github.com/anderssupertec/GitGate/internal/repository"
)

type bootstrapProvider struct {
	client *HTTPClient
}

// NewBootstrapProvider adapts the GitHub client to the provider-neutral
// repository bootstrap contract.
func NewBootstrapProvider(client *HTTPClient) repository.Bootstrapper {
	return &bootstrapProvider{client: client}
}

func (p *bootstrapProvider) ValidateWriteAccess(ctx context.Context) error {
	return p.client.ValidateRepositoryWriteAccess(ctx)
}

func (p *bootstrapProvider) FindRegisteredServerID(
	ctx context.Context,
	serverName string,
) (string, bool, error) {
	return p.client.FindRegisteredServerID(ctx, serverName)
}

func (p *bootstrapProvider) BootstrapControlRepository(
	ctx context.Context,
	serverName string,
	serverID string,
) error {
	return p.client.BootstrapControlRepository(ctx, serverName, serverID)
}

func (p *bootstrapProvider) ValidateReadAccess(ctx context.Context) error {
	return p.client.ValidateRepositoryReadAccess(ctx)
}

var _ repository.Bootstrapper = (*bootstrapProvider)(nil)
