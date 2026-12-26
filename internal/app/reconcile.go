package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/state"
)

// ReconcileGrants synchronizes firewall permissions with the local grant ledger.
func ReconcileGrants(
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

	if err := ExpireGrants(ctx, store, fw, now); err != nil {
		return fmt.Errorf("expire grants: %w", err)
	}

	if err := ActivateGrants(ctx, store, fw, now); err != nil {
		return fmt.Errorf("activate grants: %w", err)
	}

	return nil
}
