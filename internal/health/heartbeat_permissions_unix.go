//go:build !windows

package health

import "os"

func setHeartbeatFilePermissions(file *os.File) error {
	return file.Chmod(0600)
}
