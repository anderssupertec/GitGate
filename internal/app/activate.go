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

// ActivateGrants restores firewall permissions for unexpired grants.
func ActivateGrants(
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

		if !now.Before(grant.ExpiresAt) {
			continue
		}

		for _, resource := range grant.Resources {
			if err := fw.Allow(ctx, resource); err != nil {
				if statusErr := store.UpdateGrantStatus(
					ctx,
					grant.Identity,
					domain.GrantStatusFirewallError,
				); statusErr != nil {
					return fmt.Errorf(
						"allow grant resource: %w (also failed to update grant status: %v)",
						err,
						statusErr,
					)
				}

				return fmt.Errorf("allow grant resource: %w", err)
			}
		}

		if err := store.UpdateGrantStatus(
			ctx,
			grant.Identity,
			domain.GrantStatusActive,
		); err != nil {
			return fmt.Errorf("update active grant status: %w", err)
		}
	}

	return nil
}
