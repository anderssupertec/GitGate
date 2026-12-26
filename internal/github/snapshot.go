package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/events"
)

// Snapshot represents a consistent view of the control repository
// at one immutable commit.
type Snapshot interface {
	CommitSHA() string
	LoadServers(ctx context.Context) ([]domain.Server, error)
	ListAccessFiles(ctx context.Context) ([]string, error)
	LoadAccessEvents(ctx context.Context, userFile string) ([]domain.AccessEvent, error)
}

type httpSnapshot struct {
	client *HTTPClient
	sha    string
}

type commitResponse struct {
	SHA string `json:"sha"`
}

// BeginSnapshot resolves the latest commit of the configured branch
// and returns a reader pinned to that commit.
func (c *HTTPClient) BeginSnapshot(ctx context.Context) (Snapshot, error) {
	if c == nil {
		return nil, fmt.Errorf("GitHub client is required")
	}

	if c.httpClient == nil {
		return nil, fmt.Errorf("GitHub HTTP client is required")
	}

	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository) +
		"/commits"

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitHub snapshot request: %w", err)
	}

	query := request.URL.Query()
	query.Set("per_page", "1")

	if c.branch != "" {
		query.Set("sha", c.branch)
	}

	request.URL.RawQuery = query.Encode()

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("GitHub snapshot request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, fmt.Errorf("read GitHub snapshot response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return nil, formatAPIError(response.StatusCode, body)
	}

	var commits []commitResponse
	if err := json.Unmarshal(body, &commits); err != nil {
		return nil, fmt.Errorf("decode GitHub commits response: %w", err)
	}

	if len(commits) == 0 {
		if c.branch != "" {
			return nil, fmt.Errorf(
				"GitHub branch %q has no commits",
				c.branch,
			)
		}

		return nil, fmt.Errorf("GitHub default branch has no commits")
	}

	sha := strings.TrimSpace(commits[0].SHA)
	if sha == "" {
		return nil, fmt.Errorf("GitHub commit response is missing SHA")
	}

	return &httpSnapshot{
		client: c,
		sha:    sha,
	}, nil
}

func (s *httpSnapshot) CommitSHA() string {
	return s.sha
}

func (s *httpSnapshot) LoadServers(ctx context.Context) ([]domain.Server, error) {
	data, err := s.client.loadFileAtRef(ctx, "inventory.yaml", s.sha)
	if err != nil {
		return nil, fmt.Errorf("load inventory: %w", err)
	}

	servers, err := DecodeInventory(data)
	if err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}

	return servers, nil
}

func (s *httpSnapshot) ListAccessFiles(ctx context.Context) ([]string, error) {
	return s.client.listAccessFilesAtRef(ctx, s.sha)
}

func (s *httpSnapshot) LoadAccessEvents(
	ctx context.Context,
	userFile string,
) ([]domain.AccessEvent, error) {
	if err := validateAccessFilePath(userFile); err != nil {
		return nil, err
	}

	data, err := s.client.loadFileAtRef(ctx, userFile, s.sha)
	if err != nil {
		return nil, fmt.Errorf("load access events from %q: %w", userFile, err)
	}

	accessEvents, err := events.DecodeAccessEvents(data)
	if err != nil {
		return nil, fmt.Errorf("decode access events from %q: %w", userFile, err)
	}

	return accessEvents, nil
}
