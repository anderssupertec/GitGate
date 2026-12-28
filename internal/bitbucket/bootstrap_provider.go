package bitbucket

import (
	"context"

	"github.com/anderssupertec/GitGate/internal/repository"
)

type bootstrapProvider struct {
	client *HTTPClient
}

// NewBootstrapProvider adapts the Bitbucket Cloud client to the
// provider-neutral repository bootstrap contract.
func NewBootstrapProvider(client *HTTPClient) repository.Bootstrapper {
	return &bootstrapProvider{client: client}
}

func (p *bootstrapProvider) ValidateWriteAccess(ctx context.Context) error {
	return p.client.ValidateWriteAccess(ctx)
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
	return p.client.ValidateReadAccess(ctx)
}

var _ repository.Bootstrapper = (*bootstrapProvider)(nil)
