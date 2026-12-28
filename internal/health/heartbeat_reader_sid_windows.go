//go:build windows

package health

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	heartbeatDirectoryReaderMask = "0x001200A9"

	heartbeatObjectShareMode = windows.FILE_SHARE_READ |
		windows.FILE_SHARE_WRITE |
		windows.FILE_SHARE_DELETE

	heartbeatObjectOpenFlags = windows.FILE_FLAG_OPEN_REPARSE_POINT
)

var reOpenFileProc = syscall.NewLazyDLL("kernel32.dll").NewProc("ReOpenFile")

func currentHeartbeatWriterSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()

	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("get current process user SID: %w", err)
	}

	if user.User.Sid == nil || !user.User.Sid.IsValid() {
		return nil, errors.New("current process user SID is invalid")
	}

	return user.User.Sid.Copy()
}

func validateHeartbeatReaderSID(
	readerSID string,
	writerSID *windows.SID,
) (*windows.SID, error) {
	if readerSID == "" {
		return nil, errors.New("heartbeat reader SID is required")
	}

	reader, err := windows.StringToSid(readerSID)
	if err != nil {
		return nil, fmt.Errorf("parse heartbeat reader SID: %w", err)
	}

	if reader.Equals(writerSID) {
		return nil, errors.New(
			"heartbeat reader SID must differ from the GitGate writer SID",
		)
	}

	systemSID, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		return nil, fmt.Errorf("parse SYSTEM SID: %w", err)
	}

	if reader.Equals(systemSID) {
		return nil, errors.New(
			"heartbeat reader SID must not be the SYSTEM SID",
		)
	}

	administratorsSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return nil, fmt.Errorf("parse administrators SID: %w", err)
	}

	if reader.Equals(administratorsSID) {
		return nil, errors.New(
			"heartbeat reader SID must not be the administrators SID",
		)
	}

	return reader, nil
}

func heartbeatDirectorySecurityDescriptor(
	writerSID *windows.SID,
	readerSID *windows.SID,
) (*windows.SECURITY_DESCRIPTOR, error) {
	writer := writerSID.String()
	reader := readerSID.String()

	sddl := fmt.Sprintf(
		"O:%sD:P"+
			"(A;OICI;FA;;;SY)"+
			"(A;OICI;FA;;;BA)"+
			"(A;OICI;FA;;;%s)"+
			"(A;CI;%s;;;%s)"+
			"(A;OI;FR;;;%s)",
		writer,
		writer,
		heartbeatDirectoryReaderMask,
		reader,
		reader,
	)

	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf(
			"build heartbeat directory security descriptor: %w",
			err,
		)
	}

	return descriptor, nil
}

func heartbeatFileSecurityDescriptor(
	writerSID *windows.SID,
	readerSID *windows.SID,
) (*windows.SECURITY_DESCRIPTOR, error) {
	sddl := fmt.Sprintf(
		"O:%sD:P"+
			"(A;;FA;;;SY)"+
			"(A;;FA;;;BA)"+
			"(A;;FA;;;%s)"+
			"(A;;FR;;;%s)",
		writerSID.String(),
		writerSID.String(),
		readerSID.String(),
	)

	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf(
			"build heartbeat file security descriptor: %w",
			err,
		)
	}

	return descriptor, nil
}

func heartbeatDACLFromDescriptor(
	descriptor *windows.SECURITY_DESCRIPTOR,
) (*windows.ACL, error) {
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return nil, fmt.Errorf("extract heartbeat DACL: %w", err)
	}

	return dacl, nil
}

func verifyHeartbeatHandleType(
	handle windows.Handle,
	wantDirectory bool,
) error {
	var info windows.ByHandleFileInformation

	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect heartbeat object handle: %w", err)
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("heartbeat object must not be a reparse point")
	}

	isDirectory := info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0

	if isDirectory != wantDirectory {
		if wantDirectory {
			return errors.New("heartbeat path is not a directory")
		}

		return errors.New("heartbeat path is not a regular file")
	}

	return nil
}

func verifyHeartbeatHandleOwner(
	handle windows.Handle,
	writerSID *windows.SID,
) error {
	descriptor, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read heartbeat object owner: %w", err)
	}

	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("extract heartbeat object owner: %w", err)
	}

	if owner == nil || !owner.Equals(writerSID) {
		return errors.New(
			"heartbeat object owner does not match the GitGate writer identity",
		)
	}

	return nil
}

func setHeartbeatHandleDACL(
	handle windows.Handle,
	descriptor *windows.SECURITY_DESCRIPTOR,
) error {
	dacl, err := heartbeatDACLFromDescriptor(descriptor)
	if err != nil {
		return err
	}

	if err := windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set heartbeat object DACL: %w", err)
	}

	return nil
}

func openHeartbeatDirectory(
	directory string,
) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return 0, fmt.Errorf("convert heartbeat directory path: %w", err)
	}

	handle, err := windows.CreateFile(
		path,
		windows.READ_CONTROL|
			windows.WRITE_DAC|
			windows.FILE_READ_ATTRIBUTES,
		heartbeatObjectShareMode,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|
			heartbeatObjectOpenFlags,
		0,
	)
	if err != nil {
		return 0, fmt.Errorf("open heartbeat directory handle: %w", err)
	}

	return handle, nil
}

func openHeartbeatFile(
	heartbeatPath string,
) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(heartbeatPath)
	if err != nil {
		return 0, fmt.Errorf("convert heartbeat file path: %w", err)
	}

	handle, err := windows.CreateFile(
		path,
		windows.READ_CONTROL|
			windows.WRITE_DAC|
			windows.FILE_READ_ATTRIBUTES,
		heartbeatObjectShareMode,
		nil,
		windows.OPEN_EXISTING,
		heartbeatObjectOpenFlags,
		0,
	)
	if err != nil {
		return 0, err
	}

	return handle, nil
}

func setHeartbeatDirectoryACL(
	directory string,
	writerSID *windows.SID,
	readerSID *windows.SID,
) error {
	descriptor, err := heartbeatDirectorySecurityDescriptor(
		writerSID,
		readerSID,
	)
	if err != nil {
		return err
	}

	handle, err := openHeartbeatDirectory(directory)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)

	if err := verifyHeartbeatHandleType(handle, true); err != nil {
		return err
	}

	if err := verifyHeartbeatHandleOwner(handle, writerSID); err != nil {
		return fmt.Errorf(
			"verify heartbeat directory ownership: %w",
			err,
		)
	}

	if err := setHeartbeatHandleDACL(handle, descriptor); err != nil {
		return fmt.Errorf("secure heartbeat directory: %w", err)
	}

	return nil
}

// PrepareHeartbeatDirectoryForReaderSID secures a dedicated Windows
// heartbeat directory and an existing heartbeat file.
//
// The parent and child directories are pinned by handles. Directory creation,
// file opening, owner verification, and DACL updates are performed relative
// to those handles rather than by resolving the paths again.
func PrepareHeartbeatDirectoryForReaderSID(
	directory string,
	heartbeatPath string,
	readerSID string,
) error {
	if directory == "" {
		return errors.New("heartbeat directory is required")
	}

	if heartbeatPath == "" {
		return errors.New("heartbeat path is required")
	}

	directory = filepath.Clean(directory)
	heartbeatPath = filepath.Clean(heartbeatPath)

	if !filepath.IsAbs(directory) || !filepath.IsAbs(heartbeatPath) {
		return errors.New(
			"heartbeat directory and file paths must be absolute",
		)
	}

	if !equalWindowsPath(filepath.Dir(heartbeatPath), directory) {
		return errors.New(
			"heartbeat file must be a direct child of the dedicated heartbeat directory",
		)
	}

	writerSID, err := currentHeartbeatWriterSID()
	if err != nil {
		return err
	}

	reader, err := validateHeartbeatReaderSID(readerSID, writerSID)
	if err != nil {
		return err
	}

	directoryDescriptor, err := heartbeatDirectorySecurityDescriptor(
		writerSID,
		reader,
	)
	if err != nil {
		return err
	}

	fileDescriptor, err := heartbeatFileSecurityDescriptor(
		writerSID,
		reader,
	)
	if err != nil {
		return err
	}

	// Pass the complete directory path. The helper returns a pinned
	// handle to its parent and the directory's leaf name.
	parentHandle, directoryName, err := openHeartbeatParentForReaderSID(
		directory,
	)
	if err != nil {
		return fmt.Errorf("open heartbeat parent securely: %w", err)
	}
	defer windows.CloseHandle(parentHandle)

	if directoryName == "" {
		return errors.New("heartbeat directory cannot be a volume root")
	}

	directoryHandle, err := createOrOpenHeartbeatDirectoryForReaderSID(
		parentHandle,
		directoryName,
		directoryDescriptor,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(directoryHandle)

	if err := verifyHeartbeatHandleOwner(directoryHandle, writerSID); err != nil {
		return fmt.Errorf("verify heartbeat directory ownership: %w", err)
	}

	if err := setHeartbeatHandleDACL(
		directoryHandle,
		directoryDescriptor,
	); err != nil {
		return fmt.Errorf("secure heartbeat directory: %w", err)
	}

	fileName := filepath.Base(heartbeatPath)

	fileHandle, err := openHeartbeatFileRelativeForReaderSID(
		directoryHandle,
		fileName,
	)
	if err != nil {
		if isHeartbeatWindowsNotFound(err) {
			return nil
		}

		return fmt.Errorf(
			"open existing heartbeat file relative to directory: %w",
			err,
		)
	}
	defer windows.CloseHandle(fileHandle)

	if err := verifyHeartbeatHandleType(fileHandle, false); err != nil {
		return err
	}

	if err := verifyHeartbeatHandleOwner(fileHandle, writerSID); err != nil {
		return fmt.Errorf("verify existing heartbeat ownership: %w", err)
	}

	if err := setHeartbeatHandleDACL(fileHandle, fileDescriptor); err != nil {
		return fmt.Errorf("secure existing heartbeat file: %w", err)
	}

	return nil
}

func equalWindowsPath(first, second string) bool {
	first = filepath.Clean(first)
	second = filepath.Clean(second)

	return first == second || strings.EqualFold(first, second)
}

// reopenHeartbeatFileHandle obtains additional security rights for the
// same underlying file object. It does not resolve the file name again.
func reopenHeartbeatFileHandle(file *os.File) (windows.Handle, error) {
	if file == nil {
		return 0, errors.New("heartbeat file is required")
	}

	if err := reOpenFileProc.Find(); err != nil {
		return 0, fmt.Errorf("resolve ReOpenFile: %w", err)
	}

	handle, _, callErr := reOpenFileProc.Call(
		file.Fd(),
		uintptr(
			windows.READ_CONTROL|
				windows.WRITE_DAC|
				windows.FILE_READ_ATTRIBUTES,
		),
		uintptr(heartbeatObjectShareMode),
		uintptr(heartbeatObjectOpenFlags),
	)

	if handle == ^uintptr(0) {
		if callErr == syscall.Errno(0) {
			callErr = windows.GetLastError()
		}

		return 0, fmt.Errorf("ReOpenFile failed: %w", callErr)
	}

	return windows.Handle(handle), nil
}

// setHeartbeatFilePermissionsForReaderSID applies a protected read-only
// reader DACL to a heartbeat file.
//
// ReOpenFile obtains the additional security rights for the same underlying
// file object instead of resolving the file name a second time.
func setHeartbeatFilePermissionsForReaderSID(
	file *os.File,
	readerSID string,
) error {
	if file == nil {
		return errors.New("heartbeat file is required")
	}

	writerSID, err := currentHeartbeatWriterSID()
	if err != nil {
		return err
	}

	reader, err := validateHeartbeatReaderSID(readerSID, writerSID)
	if err != nil {
		return err
	}

	descriptor, err := heartbeatFileSecurityDescriptor(writerSID, reader)
	if err != nil {
		return err
	}

	handle, err := reopenHeartbeatFileHandle(file)
	if err != nil {
		return fmt.Errorf(
			"reopen temporary heartbeat handle for DACL update: %w",
			err,
		)
	}
	defer windows.CloseHandle(handle)

	if err := verifyHeartbeatHandleType(handle, false); err != nil {
		return err
	}

	if err := verifyHeartbeatHandleOwner(handle, writerSID); err != nil {
		return fmt.Errorf(
			"verify temporary heartbeat ownership: %w",
			err,
		)
	}

	if err := setHeartbeatHandleDACL(handle, descriptor); err != nil {
		return fmt.Errorf("secure temporary heartbeat file: %w", err)
	}

	return nil
}
