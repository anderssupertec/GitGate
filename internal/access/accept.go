package access

import (
	"errors"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

var ErrDuplicateGrant = errors.New("grant already accepted")

// AcceptEvent creates a grant unless the event has already been accepted.
func AcceptEvent(
	existing []domain.Grant,
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
) (domain.Grant, error) {
	grant, err := CreateGrant(identity, event, servers, firstSeenAt)
	if err != nil {
		return domain.Grant{}, err
	}

	return checkAndAccept(existing, identity, grant)
}

// AcceptEventWithMaxTTL creates a grant subject to the local maximum TTL.
func AcceptEventWithMaxTTL(
	existing []domain.Grant,
	identity domain.EventIdentity,
	event domain.AccessEvent,
	servers []domain.Server,
	firstSeenAt time.Time,
	maxTTL time.Duration,
) (domain.Grant, error) {
	grant, err := CreateGrantWithMaxTTL(
		identity,
		event,
		servers,
		firstSeenAt,
		maxTTL,
	)
	if err != nil {
		return domain.Grant{}, err
	}

	return checkAndAccept(existing, identity, grant)
}

func checkAndAccept(
	existing []domain.Grant,
	identity domain.EventIdentity,
	grant domain.Grant,
) (domain.Grant, error) {
	duplicate, err := CheckDuplicate(existing, identity, grant.Fingerprint)
	if err != nil {
		return domain.Grant{}, err
	}

	if duplicate {
		return domain.Grant{}, ErrDuplicateGrant
	}

	return grant, nil
}
