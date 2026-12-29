//go:build windows

package credentials

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	cryptProtectLocalMachine = 0x4
	maxCredentialSize        = 1024 * 1024
)

var (
	crypt32 = syscall.NewLazyDLL("Crypt32.dll")

	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")

	kernel32      = syscall.NewLazyDLL("Kernel32.dll")
	procLocalFree = kernel32.NewProc("LocalFree")

	repositoryCredentialFilePath = defaultRepositoryCredentialFilePath
)

type dataBlob struct {
	Size uint32
	Data *byte
}

func defaultRepositoryCredentialFilePath(provider string) string {
	programData := os.Getenv("ProgramData")
	if strings.TrimSpace(programData) == "" {
		programData = `C:\ProgramData`
	}

	return filepath.Join(
		programData,
		"GitGate",
		"credentials",
		provider+".dpapi",
	)
}

// ReadGitHubToken retains compatibility with existing GitHub callers.
func ReadGitHubToken() (string, error) {
	return readRepositoryToken("github")
}

// WriteGitHubToken retains compatibility with existing GitHub callers.
func WriteGitHubToken(token string) error {
	token, err := validateRepositoryToken(token, "input")
	if err != nil {
		return err
	}

	return writeRepositoryToken("github", token)
}

func readRepositoryToken(provider string) (string, error) {
	path := repositoryCredentialFilePath(provider)

	encrypted, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf(
				"%s runtime credential is not configured; run gitgate install",
				provider,
			)
		}

		return "", fmt.Errorf("read %s runtime credential: %w", provider, err)
	}

	if len(encrypted) == 0 || len(encrypted) > maxCredentialSize {
		return "", fmt.Errorf("%s runtime credential has an invalid size", provider)
	}

	decrypted, err := unprotectCredential(encrypted)
	if err != nil {
		return "", fmt.Errorf("decrypt %s runtime credential: %w", provider, err)
	}
	defer clearSecret(decrypted)

	return validateRepositoryToken(string(decrypted), "DPAPI credential")
}

func writeRepositoryToken(provider, token string) error {
	token, err := validateRepositoryToken(token, "input")
	if err != nil {
		return err
	}

	encrypted, err := protectCredential([]byte(token))
	if err != nil {
		return fmt.Errorf("encrypt %s runtime credential: %w", provider, err)
	}
	defer clearSecret(encrypted)

	path := repositoryCredentialFilePath(provider)
	directory := filepath.Dir(path)

	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}

	tempFile, err := os.CreateTemp(directory, "."+provider+"-credential-*")
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}

	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if _, err := tempFile.Write(encrypted); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write encrypted credential: %w", err)
	}

	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync encrypted credential: %w", err)
	}

	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close encrypted credential: %w", err)
	}

	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("install encrypted credential: %w", err)
	}

	return nil
}

func protectCredential(input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > maxCredentialSize {
		return nil, errors.New("credential has an invalid size")
	}

	inputBlob := dataBlob{
		Size: uint32(len(input)),
		Data: &input[0],
	}

	var outputBlob dataBlob

	result, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inputBlob)),
		0,
		0,
		0,
		0,
		cryptProtectLocalMachine,
		uintptr(unsafe.Pointer(&outputBlob)),
	)

	if result == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", callErr)
	}

	defer procLocalFree.Call(uintptr(unsafe.Pointer(outputBlob.Data)))

	if outputBlob.Data == nil || outputBlob.Size == 0 ||
		outputBlob.Size > maxCredentialSize {
		return nil, errors.New("CryptProtectData returned invalid data")
	}

	return append(
		[]byte(nil),
		unsafe.Slice(outputBlob.Data, int(outputBlob.Size))...,
	), nil
}

func unprotectCredential(input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > maxCredentialSize {
		return nil, errors.New("encrypted credential has an invalid size")
	}

	inputBlob := dataBlob{
		Size: uint32(len(input)),
		Data: &input[0],
	}

	var outputBlob dataBlob

	result, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inputBlob)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&outputBlob)),
	)

	if result == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}

	defer procLocalFree.Call(uintptr(unsafe.Pointer(outputBlob.Data)))

	if outputBlob.Data == nil || outputBlob.Size == 0 ||
		outputBlob.Size > maxCredentialSize {
		return nil, errors.New("CryptUnprotectData returned invalid data")
	}

	return append(
		[]byte(nil),
		unsafe.Slice(outputBlob.Data, int(outputBlob.Size))...,
	), nil
}

func clearSecret(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
