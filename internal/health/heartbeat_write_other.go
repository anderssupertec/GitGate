//go:build !linux && !windows

package health

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// writeHeartbeatAtPlatform preserves the path-based implementation on
// platforms that do not provide a dedicated directory-handle implementation.
func writeHeartbeatAtPlatform(
	heartbeatPath string,
	data []byte,
	setPermissions func(*os.File) error,
	createDirectory bool,
) error {
	dir := filepath.Dir(heartbeatPath)

	if createDirectory {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create heartbeat directory: %w", err)
		}
	} else {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf(
				"inspect prepared heartbeat directory: %w",
				err,
			)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf(
				"prepared heartbeat directory must not be a symbolic link",
			)
		}
		if !info.IsDir() {
			return fmt.Errorf("prepared heartbeat path is not a directory")
		}
	}

	file, err := os.CreateTemp(dir, ".heartbeat-*")
	if err != nil {
		return fmt.Errorf("create temporary heartbeat file: %w", err)
	}

	tempPath := file.Name()
	defer func() {
		_ = os.Remove(tempPath)
	}()

	if err := setPermissions(file); err != nil {
		_ = file.Close()
		return fmt.Errorf(
			"set temporary heartbeat permissions: %w",
			err,
		)
	}

	n, err := file.Write(data)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("write temporary heartbeat: %w", err)
	}
	if n != len(data) {
		_ = file.Close()
		return fmt.Errorf(
			"write temporary heartbeat: %w",
			io.ErrShortWrite,
		)
	}

	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync temporary heartbeat: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close temporary heartbeat: %w", err)
	}

	if err := replaceHeartbeatFile(tempPath, heartbeatPath); err != nil {
		return fmt.Errorf("replace heartbeat file: %w", err)
	}

	return nil
}
