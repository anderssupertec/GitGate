//go:build linux

package health

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const heartbeatReaderDirectoryMode uint32 = 02750
const heartbeatReaderFileMode os.FileMode = 0640

// PrepareHeartbeatDirectoryForReaderGroup creates or secures a dedicated
// heartbeat directory for the GitGate writer and the configured reader group.
//
// The directory must be a dedicated leaf directory. Parent directories are
// never created, chmod'ed or chown'ed by this function.
func PrepareHeartbeatDirectoryForReaderGroup(
	directory string,
	readerGID uint32,
) error {
	if directory == "" {
		return errors.New("heartbeat directory is required")
	}

	directory = filepath.Clean(directory)

	if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create heartbeat directory: %w", err)
	}

	fd, err := unix.Open(
		directory,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	if err != nil {
		return fmt.Errorf("open heartbeat directory securely: %w", err)
	}
	defer unix.Close(fd)

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return fmt.Errorf("inspect heartbeat directory: %w", err)
	}

	if stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf(
			"heartbeat directory owner UID %d does not match effective UID %d",
			stat.Uid,
			os.Geteuid(),
		)
	}

	if uint64(readerGID) > uint64(^uint(0)>>1) {
		return fmt.Errorf("reader GID %d exceeds platform integer range", readerGID)
	}

	if err := unix.Fchown(fd, -1, int(readerGID)); err != nil {
		return fmt.Errorf("set heartbeat directory group: %w", err)
	}

	if err := unix.Fchmod(fd, heartbeatReaderDirectoryMode); err != nil {
		return fmt.Errorf("set heartbeat directory permissions: %w", err)
	}

	return nil
}

// setHeartbeatFilePermissionsForReaderGroup assigns the reader group and
// read-only group permissions to an atomic-write temporary file.
func setHeartbeatFilePermissionsForReaderGroup(
	file *os.File,
	readerGID uint32,
) error {
	if file == nil {
		return errors.New("heartbeat file is required")
	}

	if uint64(readerGID) > uint64(^uint(0)>>1) {
		return fmt.Errorf("reader GID %d exceeds platform integer range", readerGID)
	}

	if err := file.Chown(-1, int(readerGID)); err != nil {
		return fmt.Errorf("set heartbeat file group: %w", err)
	}

	if err := file.Chmod(heartbeatReaderFileMode); err != nil {
		return fmt.Errorf("set heartbeat file permissions: %w", err)
	}

	return nil
}
