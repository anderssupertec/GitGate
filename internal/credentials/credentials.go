package credentials

// GitHubCredentialTarget is the Windows Credential Manager target
// used to store the GitHub runtime Personal Access Token.
const GitHubCredentialTarget = "GitGate/GitHub"

// ReadGitHubRuntimeToken reads the credential used by the running service.
//
// The existing platform-specific credential storage is retained for
// backward compatibility with already installed GitGate instances.
func ReadGitHubRuntimeToken() (string, error) {
	return ReadGitHubToken()
}

// WriteGitHubRuntimeToken stores the credential used by the running service.
//
// Bootstrap credentials must never be passed to this function.
func WriteGitHubRuntimeToken(token string) error {
	return WriteGitHubToken(token)
}
