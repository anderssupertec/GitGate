//go:build linux

package health

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const heartbeatTempNameAttempts = 16

// openOrCreateHeartbeatDirectoryPath securely opens an absolute directory
// path, creating missing components relative to already-open directory FDs.
func openOrCreateHeartbeatDirectoryPath(path string) (int, error) {
	if path == "" {
		return -1, errors.New("heartbeat directory path is required")
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return -1, fmt.Errorf("resolve heartbeat directory path: %w", err)
	}

	absolutePath = filepath.Clean(absolutePath)

	rootFD, err := unix.Open(
		"/",
		heartbeatDirectoryOpenFlags,
		0,
	)
	if err != nil {
		return -1, fmt.Errorf("open filesystem root: %w", err)
	}

	relativePath := strings.TrimPrefix(
		absolutePath,
		string(filepath.Separator),
	)
	if relativePath == "" {
		return rootFD, nil
	}

	currentFD := rootFD

	for _, component := range strings.Split(
		relativePath,
		string(filepath.Separator),
	) {
		if component == "" || component == "." {
			continue
		}

		if component == ".." {
			_ = unix.Close(currentFD)
			return -1, errors.New(
				"heartbeat directory path contains an invalid component",
			)
		}

		if err := unix.Mkdirat(currentFD, component, 0700); err != nil &&
			!errors.Is(err, unix.EEXIST) {
			_ = unix.Close(currentFD)
			return -1, fmt.Errorf(
				"create heartbeat directory component %q: %w",
				component,
				err,
			)
		}

		nextFD, err := unix.Openat(
			currentFD,
			component,
			heartbeatDirectoryOpenFlags,
			0,
		)
		if err != nil {
			_ = unix.Close(currentFD)
			return -1, fmt.Errorf(
				"open heartbeat directory component %q: %w",
				component,
				err,
			)
		}

		_ = unix.Close(currentFD)
		currentFD = nextFD
	}

	return currentFD, nil
}

// writeHeartbeatAtPlatform writes and atomically replaces a heartbeat relative
// to a pinned directory descriptor.
func writeHeartbeatAtPlatform(
	heartbeatPath string,
	data []byte,
	setPermissions func(*os.File) error,
	createDirectory bool,
) error {
	directoryPath := filepath.Dir(heartbeatPath)

	var directoryFD int
	var err error

	if createDirectory {
		directoryFD, err = openOrCreateHeartbeatDirectoryPath(directoryPath)
	} else {
		directoryFD, err = openHeartbeatDirectoryPath(directoryPath)
	}
	if err != nil {
		return fmt.Errorf("open heartbeat directory securely: %w", err)
	}
	defer unix.Close(directoryFD)

	targetName := filepath.Base(heartbeatPath)
	if targetName == "" ||
		targetName == "." ||
		targetName == string(filepath.Separator) {
		return errors.New("heartbeat file name is invalid")
	}

	var tempName string
	var file *os.File

	for attempt := 0; attempt < heartbeatTempNameAttempts; attempt++ {
		var random [16]byte

		if _, err := rand.Read(random[:]); err != nil {
			return fmt.Errorf(
				"generate temporary heartbeat name: %w",
				err,
			)
		}

		tempName = ".heartbeat-" + hex.EncodeToString(random[:])

		fd, openErr := unix.Openat(
			directoryFD,
			tempName,
			unix.O_CREAT|
				unix.O_EXCL|
				unix.O_WRONLY|
				unix.O_NOFOLLOW|
				unix.O_CLOEXEC,
			0600,
		)
		if openErr == nil {
			file = os.NewFile(uintptr(fd), tempName)
			break
		}

		if !errors.Is(openErr, unix.EEXIST) {
			return fmt.Errorf(
				"create temporary heartbeat file: %w",
				openErr,
			)
		}
	}

	if file == nil {
		return errors.New(
			"could not allocate a unique temporary heartbeat file",
		)
	}

	tempExists := true
	defer func() {
		if tempExists {
			_ = unix.Unlinkat(directoryFD, tempName, 0)
		}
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

	var targetStat unix.Stat_t

	err = unix.Fstatat(
		directoryFD,
		targetName,
		&targetStat,
		unix.AT_SYMLINK_NOFOLLOW,
	)
	if err == nil {
		if targetStat.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New(
				"existing heartbeat target is not a regular file",
			)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf(
			"inspect existing heartbeat target: %w",
			err,
		)
	}

	if err := unix.Renameat(
		directoryFD,
		tempName,
		directoryFD,
		targetName,
	); err != nil {
		return fmt.Errorf(
			"atomically replace heartbeat file: %w",
			err,
		)
	}
	tempExists = false

	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync heartbeat directory: %w", err)
	}

	return nil
}
