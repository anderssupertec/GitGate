//go:build !windows

package health

import (
	"errors"
	"time"
)

var errHeartbeatReaderSIDUnsupported = errors.New(
	"health reader SID permissions are supported only on Windows",
)

// WriteProcessHeartbeatAtWithReaderSID is not supported outside Windows.
func WriteProcessHeartbeatAtWithReaderSID(
	heartbeatPath string,
	at time.Time,
	pid int,
	readerSID string,
) error {
	return errHeartbeatReaderSIDUnsupported
}
