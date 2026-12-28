//go:build windows

package health

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	heartbeatWindowsFileAddSubdirectory = 0x00000004
	heartbeatWindowsFileOpenIf          = 3
)

// openHeartbeatParentForReaderSID walks the path from the volume root
// using directory handles and returns a pinned parent handle plus the
// leaf directory name. No intermediate reparse points are followed.
func openHeartbeatParentForReaderSID(path string) (windows.Handle, string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return windows.InvalidHandle, "", errors.New(
			"heartbeat directory path must be absolute",
		)
	}

	path = filepath.Clean(path)

	volume := filepath.VolumeName(path)
	if volume == "" {
		return windows.InvalidHandle, "", errors.New(
			"heartbeat directory path has no volume",
		)
	}

	rootPath := volume + string(filepath.Separator)

	rootPointer, err := windows.UTF16PtrFromString(rootPath)
	if err != nil {
		return windows.InvalidHandle, "", fmt.Errorf(
			"encode volume root: %w",
			err,
		)
	}

	rootAccess := uint32(
		windows.FILE_LIST_DIRECTORY |
			windows.FILE_READ_ATTRIBUTES |
			windows.FILE_TRAVERSE |
			windows.SYNCHRONIZE |
			heartbeatWindowsFileAddSubdirectory,
	)

	current, err := windows.CreateFile(
		rootPointer,
		rootAccess,
		heartbeatObjectShareMode,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, "", fmt.Errorf(
			"open volume root: %w",
			err,
		)
	}

	if err := verifyHeartbeatDirectoryHandle(current); err != nil {
		_ = windows.CloseHandle(current)
		return windows.InvalidHandle, "", fmt.Errorf(
			"verify volume root: %w",
			err,
		)
	}

	remaining := strings.TrimLeft(path[len(volume):], `\/`)
	if remaining == "" {
		return current, "", nil
	}

	components := strings.Split(
		remaining,
		string(filepath.Separator),
	)

	cleanComponents := make([]string, 0, len(components))

	for _, component := range components {
		switch component {
		case "", ".":
			continue
		case "..":
			_ = windows.CloseHandle(current)
			return windows.InvalidHandle, "", errors.New(
				"heartbeat directory path must not contain parent components",
			)
		default:
			cleanComponents = append(cleanComponents, component)
		}
	}

	if len(cleanComponents) == 0 {
		return current, "", nil
	}

	leafName := cleanComponents[len(cleanComponents)-1]
	parentComponents := cleanComponents[:len(cleanComponents)-1]

	for index, component := range parentComponents {
		access := uint32(
			windows.FILE_LIST_DIRECTORY |
				windows.FILE_READ_ATTRIBUTES |
				windows.FILE_TRAVERSE |
				windows.SYNCHRONIZE,
		)

		if index == len(parentComponents)-1 {
			access |= heartbeatWindowsFileAddSubdirectory
		}

		next, err := openHeartbeatRelative(
			current,
			component,
			access,
			windows.FILE_DIRECTORY_FILE|
				windows.FILE_OPEN_REPARSE_POINT|
				windows.FILE_SYNCHRONOUS_IO_NONALERT,
			heartbeatWindowsFileOpen,
			windows.FILE_ATTRIBUTE_NORMAL,
		)
		if err != nil {
			_ = windows.CloseHandle(current)
			return windows.InvalidHandle, "", fmt.Errorf(
				"open parent component %q: %w",
				component,
				err,
			)
		}

		if err := verifyHeartbeatDirectoryHandle(next); err != nil {
			_ = windows.CloseHandle(next)
			_ = windows.CloseHandle(current)
			return windows.InvalidHandle, "", fmt.Errorf(
				"verify parent component %q: %w",
				component,
				err,
			)
		}

		_ = windows.CloseHandle(current)
		current = next
	}

	return current, leafName, nil
}

func createOrOpenHeartbeatDirectoryForReaderSID(
	parent windows.Handle,
	name string,
	descriptor *windows.SECURITY_DESCRIPTOR,
) (windows.Handle, error) {
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) {
		return windows.InvalidHandle, errors.New(
			"invalid heartbeat directory name",
		)
	}

	namePointer, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf(
			"encode directory name: %w",
			err,
		)
	}

	var unicodeName windows.NTUnicodeString
	windows.RtlInitUnicodeString(&unicodeName, namePointer)

	objectAttributes := windows.OBJECT_ATTRIBUTES{
		Length:             uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory:      parent,
		ObjectName:         &unicodeName,
		Attributes:         windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: descriptor,
	}

	access := uint32(
		windows.FILE_LIST_DIRECTORY |
			windows.FILE_READ_ATTRIBUTES |
			windows.FILE_TRAVERSE |
			windows.READ_CONTROL |
			windows.WRITE_DAC |
			windows.SYNCHRONIZE,
	)

	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle

	err = windows.NtCreateFile(
		&handle,
		access,
		&objectAttributes,
		&ioStatus,
		nil,
		windows.FILE_ATTRIBUTE_NORMAL,
		heartbeatObjectShareMode,
		heartbeatWindowsFileOpenIf,
		windows.FILE_DIRECTORY_FILE|
			windows.FILE_OPEN_REPARSE_POINT|
			windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)

	runtime.KeepAlive(namePointer)
	runtime.KeepAlive(&unicodeName)
	runtime.KeepAlive(&objectAttributes)
	runtime.KeepAlive(descriptor)

	if err != nil {
		return windows.InvalidHandle, fmt.Errorf(
			"create or open heartbeat directory: %w",
			err,
		)
	}

	if err := verifyHeartbeatHandleType(handle, true); err != nil {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, err
	}

	return handle, nil
}

func openHeartbeatFileRelativeForReaderSID(
	directory windows.Handle,
	name string,
) (windows.Handle, error) {
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) {
		return windows.InvalidHandle, errors.New(
			"invalid heartbeat file name",
		)
	}

	return openHeartbeatRelative(
		directory,
		name,
		windows.READ_CONTROL|
			windows.WRITE_DAC|
			windows.FILE_READ_ATTRIBUTES|
			windows.SYNCHRONIZE,
		windows.FILE_NON_DIRECTORY_FILE|
			windows.FILE_OPEN_REPARSE_POINT|
			windows.FILE_SYNCHRONOUS_IO_NONALERT,
		heartbeatWindowsFileOpen,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
}
