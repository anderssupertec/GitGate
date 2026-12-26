package access

import (
	"errors"
	"time"
)

// CalculateExpiry returns the immutable expiration time of a grant.
func CalculateExpiry(firstSeenAt time.Time, duration time.Duration) (time.Time, error) {
	if firstSeenAt.IsZero() {
		return time.Time{}, errors.New("first seen time is required")
	}

	if duration <= 0 {
		return time.Time{}, errors.New("duration must be positive")
	}

	return firstSeenAt.Add(duration), nil
}
