//go:build windows

package health

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// verifyHeartbeatPathNoReparsePoints checks every component of an absolute
// Windows path without following a reparse point at the component being
// inspected.
//
// This detects existing junctions and symbolic links in the path. It does
// not pin the inspected directory handles for subsequent file operations
// and therefore does not eliminate path replacement races.
func verifyHeartbeatPathNoReparsePoints(
	path string,
	wantDirectory bool,
) error {
	if path == "" {
		return errors.New("heartbeat path is required")
	}

	if !filepath.IsAbs(path) {
		return errors.New("heartbeat path must be absolute")
	}

	path = filepath.Clean(path)

	volume := filepath.VolumeName(path)
	if volume == "" {
		return errors.New("heartbeat path has no volume")
	}

	remaining := strings.TrimLeft(
		path[len(volume):],
		string(filepath.Separator),
	)

	current := volume + string(filepath.Separator)

	components := strings.Split(
		remaining,
		string(filepath.Separator),
	)

	if remaining == "" {
		components = nil
	}

	for index, component := range components {
		if component == "" || component == "." {
			continue
		}

		current = filepath.Join(current, component)

		isFinal := index == len(components)-1
		componentMustBeDirectory := !isFinal || wantDirectory

		if err := verifyHeartbeatPathComponent(
			current,
			componentMustBeDirectory,
		); err != nil {
			return fmt.Errorf(
				"verify heartbeat path component %q: %w",
				current,
				err,
			)
		}
	}

	if len(components) == 0 {
		return verifyHeartbeatPathComponent(current, true)
	}

	return nil
}

func verifyHeartbeatPathComponent(
	path string,
	wantDirectory bool,
) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode path: %w", err)
	}

	handle, err := windows.CreateFile(
		pathPointer,
		windows.FILE_READ_ATTRIBUTES,
		heartbeatObjectShareMode,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open path component: %w", err)
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect path component: %w", err)
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("path component is a reparse point")
	}

	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	if isDirectory != wantDirectory {
		if wantDirectory {
			return errors.New("path component is not a directory")
		}

		return errors.New("final path component is a directory")
	}

	return nil
}
