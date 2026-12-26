package app

import (
	"context"
	"errors"
	"time"

	"github.com/anderssupertec/GitGate/internal/access"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/state"
)

// AcceptAndStoreGrant accepts a new event and persists its grant.
// The ledger remains authoritative if the event was accepted concurrently.
func AcceptAndStoreGrant(
	ctx context.Context,
	store state.StateStore,
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
) (domain.Grant, error) {
	return acceptAndStoreGrant(
		ctx,
		store,
		identity,
		event,
		servers,
		firstSeenAt,
		0,
	)
}

// AcceptAndStoreGrantWithMaxTTL accepts and persists a grant using the local TTL limit.
func AcceptAndStoreGrantWithMaxTTL(
	ctx context.Context,
	store state.StateStore,
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
	maxTTL time.Duration,
) (domain.Grant, error) {
	if maxTTL <= 0 {
		return domain.Grant{}, errors.New("global maximum TTL must be greater than zero")
	}

	return acceptAndStoreGrant(
		ctx,
		store,
		identity,
		event,
		servers,
		firstSeenAt,
		maxTTL,
	)
}

func acceptAndStoreGrant(
	ctx context.Context,
	store state.StateStore,
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
	maxTTL time.Duration,
) (domain.Grant, error) {
	if store == nil {
		return domain.Grant{}, errors.New("state store is required")
	}

	existing, err := store.LoadGrants(ctx)
	if err != nil {
		return domain.Grant{}, err
	}

	var grant domain.Grant

	if maxTTL > 0 {
		grant, err = access.AcceptEventWithMaxTTL(
			existing,
			identity,
			event,
			servers,
			firstSeenAt,
			maxTTL,
		)
	} else {
		grant, err = access.AcceptEvent(
			existing,
			identity,
			event,
			servers,
			firstSeenAt,
		)
	}

	if err != nil {
		return domain.Grant{}, err
	}

	if err := store.SaveGrant(ctx, grant); err != nil {
		return domain.Grant{}, err
	}

	stored, err := store.LoadGrants(ctx)
	if err != nil {
		return domain.Grant{}, err
	}

	for _, storedGrant := range stored {
		if storedGrant.Identity == identity {
			if storedGrant.Fingerprint != grant.Fingerprint {
				return domain.Grant{}, access.ErrEventIntegrityViolation
			}
			return storedGrant, nil
		}
	}

	return domain.Grant{}, errors.New("grant was not found after saving")
}
