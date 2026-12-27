//go:build linux

package health

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const heartbeatReaderDirectoryMode uint32 = 02750
const heartbeatReaderFileMode os.FileMode = 0640

const heartbeatDirectoryOpenFlags = unix.O_RDONLY |
	unix.O_DIRECTORY |
	unix.O_NOFOLLOW |
	unix.O_CLOEXEC

// openHeartbeatDirectoryPath opens an absolute directory path one component
// at a time. Each component is resolved relative to an already-open directory
// descriptor, and symbolic links are rejected.
func openHeartbeatDirectoryPath(path string) (int, error) {
	if path == "" {
		return -1, errors.New("heartbeat directory path is required")
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return -1, fmt.Errorf("resolve heartbeat directory path: %w", err)
	}

	absolutePath = filepath.Clean(absolutePath)

	if !filepath.IsAbs(absolutePath) {
		return -1, errors.New("heartbeat directory path must be absolute")
	}

	currentFD, err := unix.Open("/", heartbeatDirectoryOpenFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("open filesystem root: %w", err)
	}

	relativePath := strings.TrimPrefix(absolutePath, string(filepath.Separator))
	if relativePath == "" {
		return currentFD, nil
	}

	components := strings.Split(relativePath, string(filepath.Separator))

	for _, component := range components {
		if component == "" || component == "." {
			continue
		}

		if component == ".." {
			_ = unix.Close(currentFD)
			return -1, errors.New("heartbeat directory path contains an invalid component")
		}

		nextFD, openErr := unix.Openat(
			currentFD,
			component,
			heartbeatDirectoryOpenFlags,
			0,
		)
		if openErr != nil {
			_ = unix.Close(currentFD)
			return -1, fmt.Errorf(
				"open heartbeat directory component %q: %w",
				component,
				openErr,
			)
		}

		_ = unix.Close(currentFD)
		currentFD = nextFD
	}

	return currentFD, nil
}

// openHeartbeatDirectoryParent securely opens the parent of an absolute
// heartbeat directory path and returns its final component.
func openHeartbeatDirectoryParent(directory string) (int, string, error) {
	if directory == "" {
		return -1, "", errors.New("heartbeat directory is required")
	}

	absolutePath, err := filepath.Abs(directory)
	if err != nil {
		return -1, "", fmt.Errorf("resolve heartbeat directory path: %w", err)
	}

	absolutePath = filepath.Clean(absolutePath)

	if !filepath.IsAbs(absolutePath) {
		return -1, "", errors.New("heartbeat directory path must be absolute")
	}

	name := filepath.Base(absolutePath)
	if name == "." || name == string(filepath.Separator) {
		return -1, "", errors.New("heartbeat directory must not be a filesystem root")
	}

	parent := filepath.Dir(absolutePath)

	parentFD, err := openHeartbeatDirectoryPath(parent)
	if err != nil {
		return -1, "", fmt.Errorf("open heartbeat parent directory: %w", err)
	}

	return parentFD, name, nil
}

// PrepareHeartbeatDirectoryForReaderGroup creates or secures a dedicated
// heartbeat directory for the GitGate writer and the configured reader group.
//
// The directory must be a dedicated leaf directory. Parent directories are
// never created, chmod'ed or chown'ed by this function.
//
// Path components are opened relative to directory descriptors and symbolic
// links are rejected.
func PrepareHeartbeatDirectoryForReaderGroup(
	directory string,
	readerGID uint32,
) error {
	if directory == "" {
		return errors.New("heartbeat directory is required")
	}

	parentFD, directoryName, err := openHeartbeatDirectoryParent(directory)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)

	if err := unix.Mkdirat(parentFD, directoryName, 0700); err != nil &&
		!errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("create heartbeat directory: %w", err)
	}

	fd, err := unix.Openat(
		parentFD,
		directoryName,
		heartbeatDirectoryOpenFlags,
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
