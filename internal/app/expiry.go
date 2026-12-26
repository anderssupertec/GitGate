package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/state"
)

// ExpireGrants removes firewall permissions that no longer have active grants.
func ExpireGrants(
	ctx context.Context,
	store state.StateStore,
	fw firewall.Firewall,
	now time.Time,
) error {
	if store == nil {
		return errors.New("state store is required")
	}
	if fw == nil {
		return errors.New("firewall is required")
	}

	grants, err := store.LoadGrants(ctx)
	if err != nil {
		return fmt.Errorf("load grants: %w", err)
	}

	for _, grant := range grants {
		switch grant.Status {
		case domain.GrantStatusExpired,
			domain.GrantStatusRevocationPending,
			domain.GrantStatusRevoked:
			continue
		}

		if now.Before(grant.ExpiresAt) {
			continue
		}

		for _, resource := range grant.Resources {
			if hasActiveGrant(grants, grant.Identity, resource, now) {
				continue
			}

			if err := fw.Deny(ctx, resource); err != nil {
				statusErr := store.UpdateGrantStatus(
					ctx,
					grant.Identity,
					domain.GrantStatusFirewallError,
				)
				if statusErr != nil {
					return fmt.Errorf(
						"deny expired grant resource: %w (also failed to update grant status: %v)",
						err,
						statusErr,
					)
				}

				return fmt.Errorf("deny expired grant resource: %w", err)
			}
		}

		if err := store.UpdateGrantStatus(
			ctx,
			grant.Identity,
			domain.GrantStatusExpired,
		); err != nil {
			return fmt.Errorf("update expired grant status: %w", err)
		}
	}

	return nil
}

// hasActiveGrant reports whether another unexpired grant permits the resource.
func hasActiveGrant(
	grants []domain.Grant,
	currentIdentity domain.EventIdentity,
	resource domain.Resource,
	now time.Time,
) bool {
	for _, grant := range grants {
		if grant.Identity == currentIdentity {
			continue
		}

		switch grant.Status {
		case domain.GrantStatusExpired,
			domain.GrantStatusRevocationPending,
			domain.GrantStatusRevoked:
			continue
		}

		if !now.Before(grant.ExpiresAt) {
			continue
		}

		for _, candidate := range grant.Resources {
			if candidate == resource {
				return true
			}
		}
	}

	return false
}
