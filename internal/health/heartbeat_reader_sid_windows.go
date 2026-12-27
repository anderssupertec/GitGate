//go:build windows

package health

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	heartbeatDirectoryReaderMask = "0x001200A9"
)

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
		return nil, fmt.Errorf("build heartbeat directory security descriptor: %w", err)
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
		return nil, fmt.Errorf("build heartbeat file security descriptor: %w", err)
	}

	return descriptor, nil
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

	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("extract heartbeat directory DACL: %w", err)
	}

	err = windows.SetNamedSecurityInfo(
		directory,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("set heartbeat directory DACL: %w", err)
	}

	return nil
}

func verifyHeartbeatObjectOwner(
	path string,
	writerSID *windows.SID,
) error {
	descriptor, err := windows.GetNamedSecurityInfo(
		path,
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

// PrepareHeartbeatDirectoryForReaderSID secures a dedicated Windows
// heartbeat directory and an existing heartbeat file.
//
// The heartbeat file must be a direct child of the directory.
// Parent directory ACLs are never changed.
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
		return errors.New("heartbeat directory and file paths must be absolute")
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

	if err := os.Mkdir(directory, 0700); err != nil &&
		!errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create heartbeat directory: %w", err)
	}

	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect heartbeat directory: %w", err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("heartbeat directory must not be a symbolic link")
	}

	if !info.IsDir() {
		return errors.New("heartbeat path is not a directory")
	}

	if err := verifyHeartbeatObjectOwner(directory, writerSID); err != nil {
		return fmt.Errorf("verify heartbeat directory ownership: %w", err)
	}

	if err := setHeartbeatDirectoryACL(directory, writerSID, reader); err != nil {
		return err
	}

	if _, err := os.Lstat(heartbeatPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}

		return fmt.Errorf("inspect existing heartbeat file: %w", err)
	}

	fileInfo, err := os.Lstat(heartbeatPath)
	if err != nil {
		return fmt.Errorf("inspect existing heartbeat file: %w", err)
	}

	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
		return errors.New(
			"existing heartbeat path must be a regular file, not a link or special file",
		)
	}

	if err := verifyHeartbeatObjectOwner(heartbeatPath, writerSID); err != nil {
		return fmt.Errorf("verify existing heartbeat ownership: %w", err)
	}

	file, err := os.OpenFile(heartbeatPath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open existing heartbeat file for ACL update: %w", err)
	}
	defer file.Close()

	if err := setHeartbeatFilePermissionsForReaderSID(file, readerSID); err != nil {
		return fmt.Errorf("secure existing heartbeat file: %w", err)
	}

	return nil
}

func equalWindowsPath(first, second string) bool {
	first = filepath.Clean(first)
	second = filepath.Clean(second)

	return first == second || strings.EqualFold(first, second)
}

// setHeartbeatFilePermissionsForReaderSID applies a protected read-only
// reader DACL to a heartbeat file.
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

	dacl, _, err := descriptor.DACL()
	if err != nil {
		return fmt.Errorf("extract heartbeat file DACL: %w", err)
	}

	path, err := windows.UTF16PtrFromString(file.Name())
	if err != nil {
		return fmt.Errorf("convert heartbeat file path: %w", err)
	}

	handle, err := windows.CreateFile(
		path,
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|
			windows.FILE_SHARE_WRITE|
			windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return fmt.Errorf("open heartbeat file for DACL update: %w", err)
	}
	defer windows.CloseHandle(handle)

	err = windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|
			windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("set heartbeat file DACL: %w", err)
	}

	return nil
}
