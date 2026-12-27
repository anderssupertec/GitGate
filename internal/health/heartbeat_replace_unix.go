//go:build !windows

package health

import (
	"fmt"
	"os"
	"path/filepath"
)

// replaceHeartbeatFile atomically replaces the destination on the same filesystem.
func replaceHeartbeatFile(sourcePath, destinationPath string) error {
	if err := os.Rename(sourcePath, destinationPath); err != nil {
		return err
	}

	dir, err := os.Open(filepath.Dir(destinationPath))
	if err != nil {
		return fmt.Errorf("open heartbeat directory for sync: %w", err)
	}
	defer dir.Close()

	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync heartbeat directory: %w", err)
	}

	return nil
}
