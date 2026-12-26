package access

import "time"

// IsExpired reports whether a grant has reached its expiration time.
func IsExpired(expiresAt time.Time, now time.Time) bool {
	return !now.Before(expiresAt)
}
