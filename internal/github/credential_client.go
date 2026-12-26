package github

import (
	"fmt"
	"net/http"

	"github.com/anderssupertec/GitGate/internal/credentials"
)

// NewHTTPClientFromCredential creates a GitHub HTTP client using
// the token stored in the operating system credential store.
func NewHTTPClientFromCredential(
	controlRepo string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	token, err := credentials.ReadGitHubToken()
	if err != nil {
		return nil, fmt.Errorf("load GitHub credential: %w", err)
	}

	client, err := NewHTTPClient(controlRepo, token, httpClient)
	if err != nil {
		return nil, err
	}

	return client, nil
}

// NewHTTPClientFromCredentialForBranch creates a GitHub HTTP client
// using the stored credential and an explicitly configured branch.
func NewHTTPClientFromCredentialForBranch(
	controlRepo string,
	branch string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	token, err := credentials.ReadGitHubToken()
	if err != nil {
		return nil, fmt.Errorf("load GitHub credential: %w", err)
	}

	client, err := NewHTTPClientForBranch(
		controlRepo,
		branch,
		token,
		httpClient,
	)
	if err != nil {
		return nil, err
	}

	return client, nil
}
