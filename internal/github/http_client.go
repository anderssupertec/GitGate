package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/events"
)

const (
	githubAPIBaseURL = "https://api.github.com"
	githubUserAgent  = "GitGate"
	maxResponseSize  = 2 * 1024 * 1024
)

type HTTPClient struct {
	owner      string
	repository string
	branch     string
	token      string
	httpClient *http.Client
	baseURL    string
}

type contentsResponse struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

type apiErrorResponse struct {
	Message string `json:"message"`
}

// NewHTTPClient creates a GitHub HTTP client using the repository's default branch.
func NewHTTPClient(
	controlRepo string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	return newHTTPClient(controlRepo, "", token, httpClient)
}

// NewHTTPClientForBranch creates a GitHub HTTP client using an explicit branch.
func NewHTTPClientForBranch(
	controlRepo string,
	branch string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, fmt.Errorf("GitHub branch is required")
	}

	return newHTTPClient(controlRepo, branch, token, httpClient)
}

func newHTTPClient(
	controlRepo string,
	branch string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	parts := strings.Split(strings.TrimSpace(controlRepo), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("control repository must have owner/repository format")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("GitHub token is required")
	}

	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 15 * time.Second,
		}
	}

	safeHTTPClient := *httpClient
	safeHTTPClient.CheckRedirect = func(
		request *http.Request,
		via []*http.Request,
	) error {
		return http.ErrUseLastResponse
	}

	return &HTTPClient{
		owner:      parts[0],
		repository: parts[1],
		branch:     branch,
		token:      token,
		httpClient: &safeHTTPClient,
		baseURL:    githubAPIBaseURL,
	}, nil
}

func (c *HTTPClient) LoadServers(ctx context.Context) ([]domain.Server, error) {
	data, err := c.loadFile(ctx, "inventory.yaml")
	if err != nil {
		return nil, fmt.Errorf("load inventory: %w", err)
	}

	servers, err := DecodeInventory(data)
	if err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}

	return servers, nil
}

func (c *HTTPClient) LoadAccessEvents(
	ctx context.Context,
	userFile string,
) ([]domain.AccessEvent, error) {
	if err := validateAccessFilePath(userFile); err != nil {
		return nil, err
	}

	data, err := c.loadFile(ctx, userFile)
	if err != nil {
		return nil, fmt.Errorf("load access events from %q: %w", userFile, err)
	}

	accessEvents, err := events.DecodeAccessEvents(data)
	if err != nil {
		return nil, fmt.Errorf("decode access events from %q: %w", userFile, err)
	}

	return accessEvents, nil
}

func (c *HTTPClient) loadFile(ctx context.Context, filePath string) ([]byte, error) {
	escapedParts := make([]string, 0, 4)
	for _, part := range strings.Split(filePath, "/") {
		escapedParts = append(escapedParts, url.PathEscape(part))
	}

	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository) +
		"/contents/" + strings.Join(escapedParts, "/")

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitHub request: %w", err)
	}

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("GitHub request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, fmt.Errorf("read GitHub response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return nil, formatAPIError(response.StatusCode, body)
	}

	return decodeContentsFile(body, filePath)
}

func (c *HTTPClient) loadFileAtRef(
	ctx context.Context,
	filePath string,
	ref string,
) ([]byte, error) {
	escapedParts := make([]string, 0, 4)
	for _, part := range strings.Split(filePath, "/") {
		escapedParts = append(escapedParts, url.PathEscape(part))
	}

	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository) +
		"/contents/" + strings.Join(escapedParts, "/")

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitHub request: %w", err)
	}

	query := request.URL.Query()
	query.Set("ref", ref)
	request.URL.RawQuery = query.Encode()

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("GitHub request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, fmt.Errorf("read GitHub response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return nil, formatAPIError(response.StatusCode, body)
	}

	return decodeContentsFile(body, filePath)
}

func decodeContentsFile(body []byte, filePath string) ([]byte, error) {
	var contents contentsResponse
	if err := json.Unmarshal(body, &contents); err != nil {
		return nil, fmt.Errorf("decode GitHub Contents API response: %w", err)
	}

	if contents.Type != "file" {
		return nil, fmt.Errorf("GitHub path %q is not a file", filePath)
	}

	if contents.Encoding != "base64" {
		return nil, fmt.Errorf("unsupported GitHub file encoding %q", contents.Encoding)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("decode GitHub Contents API response: %w", err)
	}

	if _, exists := fields["content"]; !exists {
		return nil, fmt.Errorf("GitHub Contents API response is missing content")
	}

	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(contents.Content))
	if err != nil {
		return nil, fmt.Errorf("decode GitHub file content: %w", err)
	}

	return data, nil
}

func (c *HTTPClient) setRequestHeaders(request *http.Request) {
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", githubUserAgent)
}

func readResponseBody(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseSize+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxResponseSize {
		return nil, fmt.Errorf("GitHub response exceeds the size limit")
	}

	return data, nil
}

func formatAPIError(statusCode int, body []byte) error {
	var apiError apiErrorResponse

	if err := json.Unmarshal(body, &apiError); err == nil &&
		apiError.Message != "" {
		return fmt.Errorf(
			"GitHub API returned HTTP %d: %s",
			statusCode,
			apiError.Message,
		)
	}

	return fmt.Errorf("GitHub API returned HTTP %d", statusCode)
}

func validateAccessFilePath(filePath string) error {
	if filePath == "" {
		return fmt.Errorf("access file path is required")
	}

	if strings.Contains(filePath, "\\") {
		return fmt.Errorf("access file path must use forward slashes")
	}

	if strings.HasPrefix(filePath, "/") {
		return fmt.Errorf("absolute access file paths are not allowed")
	}

	parts := strings.Split(filePath, "/")
	if len(parts) < 2 || parts[0] != "access" {
		return fmt.Errorf("access file must be located under access/")
	}

	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid access file path")
		}
	}

	return nil
}
