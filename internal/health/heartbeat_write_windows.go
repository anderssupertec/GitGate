//go:build windows

package health

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	heartbeatWindowsFileAddFile      = 0x00000002
	heartbeatWindowsFileCreate       = 2
	heartbeatWindowsFileOpen         = 1
	heartbeatWindowsFileRename       = 10
	heartbeatWindowsFileDisposition  = 13
	heartbeatWindowsFileDeleteAccess = 0x00010000

	heartbeatWindowsRenameRetry = 50
	heartbeatWindowsRenameDelay = 10 * time.Millisecond
)

type heartbeatWindowsRenameInformation struct {
	ReplaceIfExists byte
	RootDirectory   windows.Handle
	FileNameLength  uint32
	FileName        [1]uint16
}

type heartbeatWindowsDispositionInformation struct {
	DeleteFile byte
}

func writeHeartbeatAtPlatform(
	heartbeatPath string,
	data []byte,
	setPermissions func(*os.File) error,
	createDirectory bool,
) error {
	if strings.TrimSpace(heartbeatPath) == "" {
		return errors.New("heartbeat path is required")
	}

	absolutePath, err := filepath.Abs(heartbeatPath)
	if err != nil {
		return fmt.Errorf("resolve heartbeat path: %w", err)
	}

	absolutePath = filepath.Clean(absolutePath)
	directory := filepath.Dir(absolutePath)
	fileName := filepath.Base(absolutePath)

	if fileName == "." || fileName == string(filepath.Separator) {
		return errors.New("heartbeat path must identify a file")
	}

	if createDirectory {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return fmt.Errorf("create heartbeat directory: %w", err)
		}
	}

	directoryHandle, err := openHeartbeatDirectoryPath(directory)
	if err != nil {
		return fmt.Errorf("open heartbeat directory securely: %w", err)
	}
	defer windows.CloseHandle(directoryHandle)

	if err := verifyHeartbeatTargetAt(directoryHandle, fileName); err != nil {
		return fmt.Errorf("verify heartbeat destination: %w", err)
	}

	tempName, tempHandle, err := createHeartbeatTemporaryFile(directoryHandle)
	if err != nil {
		return fmt.Errorf("create temporary heartbeat file: %w", err)
	}

	file := os.NewFile(uintptr(tempHandle), tempName)
	if file == nil {
		_ = deleteHeartbeatFileHandle(tempHandle)
		_ = windows.CloseHandle(tempHandle)
		return errors.New("wrap temporary heartbeat handle")
	}

	renamed := false
	fileOpen := true

	defer func() {
		if fileOpen {
			if !renamed {
				_ = deleteHeartbeatFileHandle(tempHandle)
			}
			_ = file.Close()
		}
	}()

	if err := setPermissions(file); err != nil {
		return fmt.Errorf("set temporary heartbeat permissions: %w", err)
	}

	n, err := file.Write(data)
	if err != nil {
		return fmt.Errorf("write temporary heartbeat: %w", err)
	}
	if n != len(data) {
		return fmt.Errorf("write temporary heartbeat: %w", syscall.EIO)
	}

	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync temporary heartbeat: %w", err)
	}

	if err := renameHeartbeatFileAt(
		tempHandle,
		directoryHandle,
		fileName,
	); err != nil {
		return fmt.Errorf("atomically replace heartbeat: %w", err)
	}

	renamed = true

	closeErr := file.Close()
	fileOpen = false

	if closeErr != nil {
		return fmt.Errorf("close replaced heartbeat handle: %w", closeErr)
	}

	return nil
}

// openHeartbeatDirectoryPath opens every directory component relative to an
// already-open parent directory. Each component is opened without following
// reparse points. The returned handle pins the final directory.
func openHeartbeatDirectoryPath(path string) (windows.Handle, error) {
	if path == "" {
		return windows.InvalidHandle, errors.New("directory path is required")
	}

	if !filepath.IsAbs(path) {
		return windows.InvalidHandle, errors.New("directory path must be absolute")
	}

	path = filepath.Clean(path)

	volume := filepath.VolumeName(path)
	if volume == "" {
		return windows.InvalidHandle, errors.New("directory path has no volume")
	}

	rootPath := volume + string(filepath.Separator)

	rootPointer, err := windows.UTF16PtrFromString(rootPath)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("encode volume root: %w", err)
	}

	// The volume root is opened with only the rights needed to traverse it.
	// FILE_ADD_FILE is requested only for the final heartbeat directory.
	rootAccess := uint32(
		windows.FILE_LIST_DIRECTORY |
			windows.FILE_READ_ATTRIBUTES |
			windows.SYNCHRONIZE,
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
		return windows.InvalidHandle, fmt.Errorf("open volume root: %w", err)
	}

	if err := verifyHeartbeatDirectoryHandle(current); err != nil {
		_ = windows.CloseHandle(current)
		return windows.InvalidHandle, fmt.Errorf("verify volume root: %w", err)
	}

	remaining := strings.TrimLeft(
		path[len(volume):],
		"\\/",
	)

	if remaining == "" {
		_ = windows.CloseHandle(current)
		return windows.InvalidHandle, errors.New(
			"heartbeat directory cannot be a volume root",
		)
	}

	components := strings.Split(remaining, string(filepath.Separator))

	for index, component := range components {
		if component == "" || component == "." {
			continue
		}

		isFinal := true
		for _, later := range components[index+1:] {
			if later != "" && later != "." {
				isFinal = false
				break
			}
		}

		next, err := openHeartbeatDirectoryRelative(
			current,
			component,
			isFinal,
		)
		if err != nil {
			_ = windows.CloseHandle(current)
			return windows.InvalidHandle, fmt.Errorf(
				"open directory component %q: %w",
				component,
				err,
			)
		}

		_ = windows.CloseHandle(current)
		current = next
	}

	return current, nil
}

func openHeartbeatDirectoryRelative(
	parent windows.Handle,
	name string,
	allowCreate bool,
) (windows.Handle, error) {
	access := uint32(
		windows.FILE_LIST_DIRECTORY |
			windows.FILE_READ_ATTRIBUTES |
			windows.FILE_TRAVERSE |
			windows.SYNCHRONIZE,
	)

	if allowCreate {
		access |= heartbeatWindowsFileAddFile
	}

	handle, err := openHeartbeatRelative(
		parent,
		name,
		access,
		windows.FILE_DIRECTORY_FILE|
			windows.FILE_OPEN_REPARSE_POINT|
			windows.FILE_SYNCHRONOUS_IO_NONALERT,
		heartbeatWindowsFileOpen,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		return windows.InvalidHandle, err
	}

	if err := verifyHeartbeatDirectoryHandle(handle); err != nil {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, err
	}

	return handle, nil
}

func verifyHeartbeatDirectoryHandle(handle windows.Handle) error {
	var info windows.ByHandleFileInformation

	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect directory handle: %w", err)
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("directory component is a reparse point")
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("path component is not a directory")
	}

	return nil
}

// openHeartbeatRelative opens one child relative to a pinned directory handle.
func openHeartbeatRelative(
	parent windows.Handle,
	name string,
	access uint32,
	options uint32,
	disposition uint32,
	attributes uint32,
) (windows.Handle, error) {
	if name == "" ||
		name == "." ||
		name == ".." ||
		strings.ContainsAny(name, `/\`) {
		return windows.InvalidHandle, errors.New("invalid relative file name")
	}

	namePointer, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("encode relative name: %w", err)
	}

	var unicodeName windows.NTUnicodeString
	windows.RtlInitUnicodeString(&unicodeName, namePointer)

	objectAttributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    &unicodeName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}

	var ioStatus windows.IO_STATUS_BLOCK
	var handle windows.Handle

	err = windows.NtCreateFile(
		&handle,
		access,
		&objectAttributes,
		&ioStatus,
		nil,
		attributes,
		windows.FILE_SHARE_READ|
			windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		disposition,
		options,
		0,
		0,
	)

	runtime.KeepAlive(namePointer)
	runtime.KeepAlive(&unicodeName)
	runtime.KeepAlive(&objectAttributes)

	if err != nil {
		return windows.InvalidHandle, err
	}

	return handle, nil
}

func verifyHeartbeatTargetAt(
	directory windows.Handle,
	name string,
) error {
	handle, err := openHeartbeatRelative(
		directory,
		name,
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_NON_DIRECTORY_FILE|
			windows.FILE_OPEN_REPARSE_POINT|
			windows.FILE_SYNCHRONOUS_IO_NONALERT,
		heartbeatWindowsFileOpen,
		windows.FILE_ATTRIBUTE_NORMAL,
	)
	if err != nil {
		if isHeartbeatWindowsNotFound(err) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect existing heartbeat: %w", err)
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("heartbeat destination is a reparse point")
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return errors.New("heartbeat destination is a directory")
	}

	return nil
}

func isHeartbeatWindowsNotFound(err error) bool {
	var status windows.NTStatus
	if errors.As(err, &status) {
		code := status.Errno()
		return code == syscall.Errno(2) ||
			code == syscall.Errno(3)
	}

	return errors.Is(err, syscall.Errno(2)) ||
		errors.Is(err, syscall.Errno(3))
}

func createHeartbeatTemporaryFile(
	directory windows.Handle,
) (string, windows.Handle, error) {
	for attempt := 0; attempt < 10; attempt++ {
		var randomBytes [16]byte

		if _, err := rand.Read(randomBytes[:]); err != nil {
			return "", windows.InvalidHandle, fmt.Errorf(
				"generate temporary file name: %w",
				err,
			)
		}

		name := ".heartbeat-" + hex.EncodeToString(randomBytes[:])

		handle, err := openHeartbeatRelative(
			directory,
			name,
			windows.FILE_WRITE_DATA|
				windows.FILE_READ_ATTRIBUTES|
				heartbeatWindowsFileDeleteAccess|
				windows.SYNCHRONIZE,
			windows.FILE_NON_DIRECTORY_FILE|
				windows.FILE_OPEN_REPARSE_POINT|
				windows.FILE_SYNCHRONOUS_IO_NONALERT,
			heartbeatWindowsFileCreate,
			windows.FILE_ATTRIBUTE_NORMAL|
				windows.FILE_ATTRIBUTE_TEMPORARY,
		)
		if err == nil {
			return name, handle, nil
		}

		var status windows.NTStatus
		if errors.As(err, &status) &&
			status.Errno() == syscall.Errno(80) {
			continue
		}

		return "", windows.InvalidHandle, err
	}

	return "", windows.InvalidHandle, errors.New(
		"could not allocate a unique temporary heartbeat name",
	)
}

func renameHeartbeatFileAt(
	file windows.Handle,
	directory windows.Handle,
	destinationName string,
) error {
	name, err := windows.UTF16FromString(destinationName)
	if err != nil {
		return fmt.Errorf("encode destination name: %w", err)
	}

	name = name[:len(name)-1]

	headerOffset := unsafe.Offsetof(
		heartbeatWindowsRenameInformation{}.FileName,
	)
	bufferBytes := int(headerOffset) + len(name)*2
	wordSize := int(unsafe.Sizeof(uintptr(0)))
	wordCount := (bufferBytes + wordSize - 1) / wordSize

	storage := make([]uintptr, wordCount)
	info := (*heartbeatWindowsRenameInformation)(
		unsafe.Pointer(&storage[0]),
	)

	info.ReplaceIfExists = 1
	info.RootDirectory = directory
	info.FileNameLength = uint32(len(name) * 2)

	fileName := unsafe.Slice(
		&info.FileName[0],
		len(name),
	)
	copy(fileName, name)

	defer runtime.KeepAlive(storage)

	for attempt := 0; attempt <= heartbeatWindowsRenameRetry; attempt++ {
		var ioStatus windows.IO_STATUS_BLOCK

		err := windows.NtSetInformationFile(
			file,
			&ioStatus,
			(*byte)(unsafe.Pointer(info)),
			uint32(bufferBytes),
			heartbeatWindowsFileRename,
		)
		if err == nil {
			return nil
		}

		if !isRetryableHeartbeatWindowsError(err) {
			return fmt.Errorf("NtSetInformationFile rename: %w", err)
		}

		if attempt == heartbeatWindowsRenameRetry {
			return fmt.Errorf(
				"rename failed after %d attempts: %w",
				heartbeatWindowsRenameRetry+1,
				err,
			)
		}

		time.Sleep(heartbeatWindowsRenameDelay)
	}

	return syscall.EINVAL
}

func deleteHeartbeatFileHandle(handle windows.Handle) error {
	info := heartbeatWindowsDispositionInformation{
		DeleteFile: 1,
	}

	var ioStatus windows.IO_STATUS_BLOCK

	return windows.NtSetInformationFile(
		handle,
		&ioStatus,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
		heartbeatWindowsFileDisposition,
	)
}

func isRetryableHeartbeatWindowsError(err error) bool {
	var status windows.NTStatus
	if errors.As(err, &status) {
		return isRetryableHeartbeatReplaceError(status.Errno())
	}

	return isRetryableHeartbeatReplaceError(err)
}
