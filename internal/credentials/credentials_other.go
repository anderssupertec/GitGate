//go:build !windows

package credentials

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const GitHubTokenEnvironmentVariable = "GITGATE_GITHUB_TOKEN"

// ReadGitHubToken reads the GitHub token from the process environment.
func ReadGitHubToken() (string, error) {
	token, exists := os.LookupEnv(GitHubTokenEnvironmentVariable)
	if !exists {
		return "", fmt.Errorf(
			"GitHub credential is not configured: set the %s environment variable",
			GitHubTokenEnvironmentVariable,
		)
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("GitHub credential environment variable is empty")
	}

	if strings.ContainsRune(token, '\x00') {
		return "", errors.New("GitHub credential contains an invalid character")
	}

	return token, nil
}
