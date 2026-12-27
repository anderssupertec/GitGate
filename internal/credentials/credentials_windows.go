//go:build windows

package credentials

import (
	"fmt"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	credentialTypeGeneric       = 1
	credentialPersistLocalMachine = 2
	errorNotFound               = syscall.Errno(1168)
	maxCredentialBlobSize       = 2560
)

var (
	advapi32        = syscall.NewLazyDLL("Advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

type windowsCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// ReadGitHubToken reads the GitHub token from Windows Credential Manager.
func ReadGitHubToken() (string, error) {
	target, err := syscall.UTF16PtrFromString(GitHubCredentialTarget)
	if err != nil {
		return "", fmt.Errorf("prepare credential target: %w", err)
	}

	var credential *windowsCredential

	result, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		credentialTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&credential)),
	)

	if result == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && errno == errorNotFound {
			return "", fmt.Errorf(
				"GitHub credential %q was not found in Windows Credential Manager",
				GitHubCredentialTarget,
			)
		}

		return "", fmt.Errorf("read GitHub credential: %w", callErr)
	}

	if credential == nil {
		return "", fmt.Errorf("Windows Credential Manager returned an empty credential")
	}

	defer procCredFree.Call(uintptr(unsafe.Pointer(credential)))

	if credential.CredentialBlob == nil {
		return "", fmt.Errorf("GitHub credential has an empty password")
	}

	size := credential.CredentialBlobSize
	if size == 0 || size > maxCredentialBlobSize {
		return "", fmt.Errorf("GitHub credential has an invalid password size")
	}

	if size%2 != 0 {
		return "", fmt.Errorf("GitHub credential password has an invalid encoding")
	}

	units := unsafe.Slice(
		(*uint16)(unsafe.Pointer(credential.CredentialBlob)),
		int(size/2),
	)

	token := strings.TrimRight(string(utf16.Decode(units)), "\x00")

	return validateGitHubToken(token, "Windows Credential Manager")
}

// WriteGitHubToken stores the token in Windows Credential Manager.
func WriteGitHubToken(token string) error {
	token = strings.TrimSpace(token)

	if token == "" {
		return fmt.Errorf("GitHub credential is empty")
	}

	if strings.ContainsRune(token, '\x00') {
		return fmt.Errorf("GitHub credential contains an invalid character")
	}

	units := utf16.Encode([]rune(token))
	blobSize := len(units) * 2

	if blobSize == 0 || blobSize > maxCredentialBlobSize {
		return fmt.Errorf(
			"GitHub credential size %d exceeds the Windows Credential Manager limit",
			blobSize,
		)
	}

	target, err := syscall.UTF16PtrFromString(GitHubCredentialTarget)
	if err != nil {
		return fmt.Errorf("prepare credential target: %w", err)
	}

	userName, err := syscall.UTF16PtrFromString("GitGate")
	if err != nil {
		return fmt.Errorf("prepare credential username: %w", err)
	}

	credential := windowsCredential{
		Type:               credentialTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(blobSize),
		CredentialBlob:     (*byte)(unsafe.Pointer(&units[0])),
		Persist:            credentialPersistLocalMachine,
		UserName:           userName,
	}

	result, _, callErr := procCredWriteW.Call(
		uintptr(unsafe.Pointer(&credential)),
		0,
	)

	if result == 0 {
		return fmt.Errorf("write GitHub credential to Windows Credential Manager: %w", callErr)
	}

	return nil
}

func validateGitHubToken(token string, source string) (string, error) {
	token = strings.TrimSpace(token)

	if token == "" {
		return "", fmt.Errorf("GitHub credential from %s is empty", source)
	}

	if strings.ContainsRune(token, '\x00') {
		return "", fmt.Errorf("GitHub credential from %s contains an invalid character", source)
	}

	return token, nil
}