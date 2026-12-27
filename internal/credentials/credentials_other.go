//go:build !windows

package credentials

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	GitHubTokenEnvironmentVariable = "GITGATE_GITHUB_TOKEN"
	defaultGitHubTokenFilePath     = "/etc/gitgate/github.token"
)

var githubTokenFilePath = defaultGitHubTokenFilePath

// ReadGitHubToken reads the GitHub token from the process environment
// or from the protected system credential file.
func ReadGitHubToken() (string, error) {
	token, exists := os.LookupEnv(GitHubTokenEnvironmentVariable)
	if exists {
		return validateGitHubToken(token, "environment variable")
	}

	data, err := os.ReadFile(githubTokenFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf(
				"GitHub credential is not configured: set %s or run gitgate install",
				GitHubTokenEnvironmentVariable,
			)
		}

		return "", fmt.Errorf("read GitHub credential file: %w", err)
	}

	info, err := os.Stat(githubTokenFilePath)
	if err != nil {
		return "", fmt.Errorf("inspect GitHub credential file: %w", err)
	}

	if info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf(
			"GitHub credential file %q has insecure permissions %04o; expected 0600",
			githubTokenFilePath,
			info.Mode().Perm(),
		)
	}

	return validateGitHubToken(string(data), "credential file")
}

// WriteGitHubToken stores the token in a root-protected system file.
// The file is replaced atomically and receives permissions 0600.
func WriteGitHubToken(token string) error {
	token, err := validateGitHubToken(token, "input")
	if err != nil {
		return err
	}

	directory := filepath.Dir(githubTokenFilePath)

	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create GitHub credential directory: %w", err)
	}

	tempFile, err := os.CreateTemp(directory, ".github-token-*")
	if err != nil {
		return fmt.Errorf("create temporary GitHub credential file: %w", err)
	}

	tempPath := tempFile.Name()
	defer os.Remove(tempPath)

	if err := tempFile.Chmod(0600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set GitHub credential file permissions: %w", err)
	}

	if _, err := tempFile.WriteString(token); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write GitHub credential file: %w", err)
	}

	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync GitHub credential file: %w", err)
	}

	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close GitHub credential file: %w", err)
	}

	if err := os.Rename(tempPath, githubTokenFilePath); err != nil {
		return fmt.Errorf("install GitHub credential file: %w", err)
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