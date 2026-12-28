//go:build !windows

package credentials

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultGitHubTokenFilePath = "/etc/gitgate/github.token"

var (
	githubTokenFilePath = defaultGitHubTokenFilePath

	repositoryTokenFilePath = func(provider string) string {
		if provider == "github" {
			return githubTokenFilePath
		}
		return filepath.Join("/etc/gitgate", provider+".token")
	}
)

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
	envName := repositoryTokenEnvironmentVariable(provider)
	token, exists := os.LookupEnv(envName)
	if exists {
		return validateRepositoryToken(token, "environment variable")
	}

	filePath := repositoryTokenFilePath(provider)
	data, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf(
				"%s credential is not configured: set %s or run gitgate install",
				provider,
				envName,
			)
		}
		return "", fmt.Errorf("read %s credential file: %w", provider, err)
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return "", fmt.Errorf("inspect %s credential file: %w", provider, err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf(
			"%s credential file %q has insecure permissions %04o; expected 0600",
			provider,
			filePath,
			info.Mode().Perm(),
		)
	}

	return validateRepositoryToken(string(data), "credential file")
}

func writeRepositoryToken(provider, token string) error {
	filePath := repositoryTokenFilePath(provider)
	directory := filepath.Dir(filePath)

	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create %s credential directory: %w", provider, err)
	}

	tempFile, err := os.CreateTemp(directory, "."+provider+"-token-*")
	if err != nil {
		return fmt.Errorf("create temporary %s credential file: %w", provider, err)
	}

	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := tempFile.Chmod(0600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set %s credential file permissions: %w", provider, err)
	}
	if _, err := tempFile.WriteString(token); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write %s credential file: %w", provider, err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync %s credential file: %w", provider, err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close %s credential file: %w", provider, err)
	}
	if err := os.Rename(tempPath, filePath); err != nil {
		return fmt.Errorf("install %s credential file: %w", provider, err)
	}

	return nil
}

func repositoryTokenEnvironmentVariable(provider string) string {
	return "GITGATE_" + strings.ToUpper(provider) + "_TOKEN"
}

// validateGitHubToken is retained for compatibility with package tests.
func validateGitHubToken(token, source string) (string, error) {
	return validateRepositoryToken(token, source)
}
