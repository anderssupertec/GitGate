//go:build windows

package health

import (
	"os"
	"time"
)

// WriteProcessHeartbeatAtWithReaderSID writes a process heartbeat and applies
// the configured read-only Windows reader ACL to the temporary file before
// atomically replacing the destination heartbeat.
//
// The heartbeat directory must already have been prepared with
// PrepareHeartbeatDirectoryForReaderSID.
func WriteProcessHeartbeatAtWithReaderSID(
	heartbeatPath string,
	at time.Time,
	pid int,
	readerSID string,
) error {
	identity, err := ProcessIdentity(pid)
	if err != nil {
		return err
	}

	return writeHeartbeatAtWithPermissions(
		heartbeatPath,
		Heartbeat{
			Timestamp:       at,
			PID:             pid,
			ProcessIdentity: identity,
		},
		func(file *os.File) error {
			return setHeartbeatFilePermissionsForReaderSID(file, readerSID)
		},
		false,
	)
}
