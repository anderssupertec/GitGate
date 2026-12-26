//go:build !windows

package credentials

import "errors"

// ReadGitHubToken is available only on Windows.
func ReadGitHubToken() (string, error) {
	return "", errors.New("Windows Credential Manager is available only on Windows")
}
