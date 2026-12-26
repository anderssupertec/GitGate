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
	credentialTypeGeneric = 1
	errorNotFound         = syscall.Errno(1168)
	maxCredentialBlobSize = 2560
)

var (
	advapi32      = syscall.NewLazyDLL("Advapi32.dll")
	procCredReadW = advapi32.NewProc("CredReadW")
	procCredFree  = advapi32.NewProc("CredFree")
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

	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("GitHub credential password is empty")
	}

	if strings.ContainsRune(token, '\x00') {
		return "", fmt.Errorf("GitHub credential password contains an invalid character")
	}

	return token, nil
}
