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

	duplicate, err := CheckDuplicate(existing, identity, grant.Fingerprint)
	if err != nil {
		return domain.Grant{}, err
	}

	if duplicate {
		return domain.Grant{}, ErrDuplicateGrant
	}

	return grant, nil
}
