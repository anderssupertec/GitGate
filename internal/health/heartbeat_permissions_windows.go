//go:build windows

package health

import (
	"fmt"
	"os"
)

func setHeartbeatFilePermissions(file *os.File) error {
	// Windows permissions are managed through NTFS ACLs.
	// CreateTemp uses mode 0600, which can set the READONLY attribute.
	// Chmod(0666) clears READONLY without changing the inherited NTFS ACL.
	if err := file.Chmod(0666); err != nil {
		return fmt.Errorf("clear temporary heartbeat read-only attribute: %w", err)
	}

	return nil
}
