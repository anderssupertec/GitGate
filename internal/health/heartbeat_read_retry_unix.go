//go:build !windows

package health

import "time"

const heartbeatReadRetryCount = 0

func isRetryableHeartbeatReadError(err error) bool {
	return false
}

func heartbeatReadRetryDelay() time.Duration {
	return 0
}
