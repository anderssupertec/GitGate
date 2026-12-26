package access

import (
	"errors"

	"github.com/anderssupertec/GitGate/internal/domain"
)

var ErrEventIntegrityViolation = errors.New("event integrity violation")

// CheckDuplicate checks whether an event has already been accepted.
func CheckDuplicate(
	existing []domain.Grant,
	identity domain.EventIdentity,
	fingerprint [32]byte,
) (bool, error) {
	for _, grant := range existing {
		if grant.Identity != identity {
			continue
		}

		if grant.Fingerprint != fingerprint {
			return false, ErrEventIntegrityViolation
		}

		return true, nil
	}

	return false, nil
}
