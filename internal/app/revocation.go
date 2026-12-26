package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/state"
)

// RevokeServerGrants removes all grants associated with a disabled server.
func RevokeServerGrants(
	ctx context.Context,
	store state.StateStore,
	fw firewall.Firewall,
	serverID string,
) error {
	if store == nil {
		return errors.New("state store is required")
	}

	if fw == nil {
		return errors.New("firewall is required")
	}

	if serverID == "" {
		return errors.New("server ID is required")
	}

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		return fmt.Errorf("load grants: %w", err)
	}

	// First mark every affected grant as pending.
	// This prevents ActivateGrants from restoring permissions if
	// firewall removal fails or the process stops unexpectedly.
	for _, grant := range grants {
		if grant.Status == domain.GrantStatusRevoked {
			continue
		}

		if grant.Status == domain.GrantStatusExpired {
			continue
		}

		if !grantContainsServer(grant, serverID) {
			continue
		}

		if grant.Status != domain.GrantStatusRevocationPending {
			if err := store.UpdateGrantStatus(
				ctx,
				grant.Identity,
				domain.GrantStatusRevocationPending,
			); err != nil {
				return fmt.Errorf("mark grant for revocation: %w", err)
			}
		}
	}

	// Reload statuses after persisting the pending state.
	grants, err = store.LoadGrants(ctx)
	if err != nil {
		return fmt.Errorf("reload grants: %w", err)
	}

	// Remove every unique firewall resource belonging to this server.
	denied := make(map[domain.Resource]struct{})

	for _, grant := range grants {
		if grant.Status != domain.GrantStatusRevocationPending {
			continue
		}

		for _, resource := range grant.Resources {
			if resource.ServerID != serverID {
				continue
			}

			if _, exists := denied[resource]; exists {
				continue
			}

			if err := fw.Deny(ctx, resource); err != nil {
				return fmt.Errorf("deny resource during server revocation: %w", err)
			}

			denied[resource] = struct{}{}
		}
	}

	// Mark grants revoked only after all firewall removals succeeded.
	for _, grant := range grants {
		if grant.Status != domain.GrantStatusRevocationPending {
			continue
		}

		if !grantContainsServer(grant, serverID) {
			continue
		}

		if err := store.UpdateGrantStatus(
			ctx,
			grant.Identity,
			domain.GrantStatusRevoked,
		); err != nil {
			return fmt.Errorf("mark grant revoked: %w", err)
		}
	}

	return nil
}

func grantContainsServer(grant domain.Grant, serverID string) bool {
	for _, resource := range grant.Resources {
		if resource.ServerID == serverID {
			return true
		}
	}

	return false
}
