package firewall

import (
	"context"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// Firewall defines platform-independent firewall operations.
type Firewall interface {
	// Allow permits traffic matching the specified resource.
	// The operation must be idempotent.
	Allow(ctx context.Context, resource domain.Resource) error

	// Deny removes the GitGate-managed permission for the resource.
	// It must never remove administrator-managed rules.
	Deny(ctx context.Context, resource domain.Resource) error
}
