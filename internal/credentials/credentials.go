package credentials

import (
	"fmt"
	"strings"
)

// GitHubCredentialTarget is retained for compatibility with existing installs.
const GitHubCredentialTarget = "GitGate/GitHub"

const GitHubTokenEnvironmentVariable = "GITGATE_GITHUB_TOKEN"

// ReadGitHubRuntimeToken reads the runtime GitHub credential.
func ReadGitHubRuntimeToken() (string, error) {
	return ReadRepositoryRuntimeToken("github")
}

// WriteGitHubRuntimeToken stores the runtime GitHub credential.
func WriteGitHubRuntimeToken(token string) error {
	return WriteRepositoryRuntimeToken("github", token)
}

// ReadRepositoryRuntimeToken reads a provider-specific runtime token.
func ReadRepositoryRuntimeToken(provider string) (string, error) {
	provider, err := normalizeProvider(provider)
	if err != nil {
		return "", err
	}

	return readRepositoryToken(provider)
}

// WriteRepositoryRuntimeToken stores a provider-specific runtime token.
func WriteRepositoryRuntimeToken(provider, token string) error {
	provider, err := normalizeProvider(provider)
	if err != nil {
		return err
	}

	token, err = validateRepositoryToken(token, "input")
	if err != nil {
		return err
	}

	return writeRepositoryToken(provider, token)
}

func normalizeProvider(provider string) (string, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))

	switch provider {
	case "github", "gitlab", "gitea", "forgejo", "bitbucket":
		return provider, nil
	default:
		return "", fmt.Errorf("unsupported repository credential provider %q", provider)
	}
}

func validateRepositoryToken(token, source string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("repository credential from %s is empty", source)
	}
	if strings.ContainsRune(token, '\x00') {
		return "", fmt.Errorf("repository credential from %s contains an invalid character", source)
	}
	return token, nil
}
