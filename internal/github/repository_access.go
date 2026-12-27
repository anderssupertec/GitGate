package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type repositoryAccessResponse struct {
	FullName    string `json:"full_name"`
	Archived    bool   `json:"archived"`
	Permissions *struct {
		Push *bool `json:"push"`
	} `json:"permissions"`
}

// ValidateRepositoryWriteAccess verifies that the configured token can
// access the repository and has permission to push changes.
//
// The method performs a read-only request. It never creates, updates,
// or deletes repository content.
func (c *HTTPClient) ValidateRepositoryWriteAccess(
	ctx context.Context,
) error {
	if c == nil {
		return errors.New("GitHub client is required")
	}

	if c.httpClient == nil {
		return errors.New("GitHub HTTP client is required")
	}

	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository)

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return fmt.Errorf("create repository access request: %w", err)
	}

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("check GitHub repository access: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return fmt.Errorf("read repository access response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return formatAPIError(response.StatusCode, body)
	}

	var repository repositoryAccessResponse
	if err := json.Unmarshal(body, &repository); err != nil {
		return fmt.Errorf("decode repository access response: %w", err)
	}

	expectedName := c.owner + "/" + c.repository

	if !strings.EqualFold(repository.FullName, expectedName) {
		return fmt.Errorf(
			"GitHub returned repository %q, expected %q",
			repository.FullName,
			expectedName,
		)
	}

	if repository.Archived {
		return errors.New("GitHub control repository is archived")
	}

	if repository.Permissions == nil ||
		repository.Permissions.Push == nil {
		return errors.New(
			"GitHub did not provide repository push permissions; " +
				"cannot verify write access",
		)
	}

	if !*repository.Permissions.Push {
		return errors.New(
			"GitHub token does not have write access to the control repository; " +
				"grant Contents: Read and write permission",
		)
	}

	return nil
}
