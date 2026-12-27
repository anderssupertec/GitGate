//go:build windows

package health

import (
	"errors"
	"syscall"
	"time"
)

const (
	heartbeatReadRetryCount = 50
	heartbeatReadRetryWait  = 10 * time.Millisecond
)

func isRetryableHeartbeatReadError(err error) bool {
	return errors.Is(err, syscall.Errno(5)) ||
		errors.Is(err, syscall.Errno(32)) ||
		errors.Is(err, syscall.Errno(33))
}

func heartbeatReadRetryDelay() time.Duration {
	return heartbeatReadRetryWait
}
