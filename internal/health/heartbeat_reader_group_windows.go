//go:build windows

package health

import (
	"errors"
	"os"
)

var errHeartbeatReaderGroupUnsupported = errors.New(
	"health reader group permissions are supported only on Linux",
)

// PrepareHeartbeatDirectoryForReaderGroup is not supported on Windows.
// Windows heartbeat permissions will be implemented separately using NTFS ACLs.
func PrepareHeartbeatDirectoryForReaderGroup(
	directory string,
	readerGID uint32,
) error {
	return errHeartbeatReaderGroupUnsupported
}

// setHeartbeatFilePermissionsForReaderGroup is not supported on Windows.
// Windows heartbeat permissions will be implemented separately using NTFS ACLs.
func setHeartbeatFilePermissionsForReaderGroup(
	file *os.File,
	readerGID uint32,
) error {
	return errHeartbeatReaderGroupUnsupported
}
