package gitlab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/anderssupertec/GitGate/internal/credentials"
)

const (
	gitLabUserAgent = "GitGate"
	maxResponseSize = 2 * 1024 * 1024
)

type HTTPClient struct {
	projectID string
	branch    string
	token     string
	apiURL    string
	client    *http.Client
}

type commitResponse struct {
	ID string `json:"id"`
}

type fileResponse struct {
	FilePath string `json:"file_path"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

type treeEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
}

type apiErrorResponse struct {
	Message string `json:"message"`
	Error   string `json:"error"`
}

// NewHTTPClient creates a GitLab client for a repository URL.
func NewHTTPClient(
	repositoryURL string,
	branch string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(repositoryURL))
	if err != nil {
		return nil, fmt.Errorf("parse GitLab repository URL: %w", err)
	}

	if (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid GitLab repository URL")
	}

	repositoryPath := strings.Trim(parsed.EscapedPath(), "/")
	if repositoryPath == "" {
		return nil, fmt.Errorf("GitLab repository path is required")
	}

	decodedPath, err := url.PathUnescape(repositoryPath)
	if err != nil {
		return nil, fmt.Errorf("decode GitLab repository path: %w", err)
	}

	parts := strings.Split(decodedPath, "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf(
			"GitLab repository URL must include a namespace and project",
		)
	}

	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid GitLab repository path")
		}
	}

	parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], ".git")
	if parts[len(parts)-1] == "" {
		return nil, fmt.Errorf("GitLab project name is required")
	}

	projectID := strings.Join(parts, "/")

	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, fmt.Errorf("GitLab branch is required")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("GitLab token is required")
	}

	if strings.ContainsRune(token, '\x00') {
		return nil, fmt.Errorf("GitLab token contains an invalid character")
	}

	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 15 * time.Second,
		}
	}

	safeClient := *httpClient
	safeClient.CheckRedirect = func(
		request *http.Request,
		via []*http.Request,
	) error {
		return http.ErrUseLastResponse
	}

	return &HTTPClient{
		projectID: projectID,
		branch:    branch,
		token:     token,
		apiURL:    parsed.Scheme + "://" + parsed.Host + "/api/v4",
		client:    &safeClient,
	}, nil
}

// NewHTTPClientFromCredentialForBranch creates a GitLab client
// using the provider-specific runtime credential.
func NewHTTPClientFromCredentialForBranch(
	repositoryURL string,
	branch string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	token, err := credentials.ReadRepositoryRuntimeToken("gitlab")
	if err != nil {
		return nil, fmt.Errorf("load GitLab runtime credential: %w", err)
	}

	return NewHTTPClient(repositoryURL, branch, token, httpClient)
}

func (c *HTTPClient) projectEndpoint(resource string) string {
	escapedProject := url.PathEscape(c.projectID)

	return strings.TrimRight(c.apiURL, "/") +
		"/projects/" + escapedProject + "/" + strings.TrimLeft(resource, "/")
}

func (c *HTTPClient) newRequest(
	ctx context.Context,
	method string,
	endpoint string,
) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitLab request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("PRIVATE-TOKEN", c.token)
	request.Header.Set("User-Agent", gitLabUserAgent)

	return request, nil
}

func (c *HTTPClient) do(
	request *http.Request,
) ([]byte, http.Header, error) {
	response, err := c.client.Do(request)
	if err != nil {
		return nil, nil, fmt.Errorf("GitLab request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read GitLab response: %w", err)
	}

	if len(body) > maxResponseSize {
		return nil, nil, fmt.Errorf("GitLab response exceeds the size limit")
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, nil, formatAPIError(response.StatusCode, body)
	}

	return body, response.Header, nil
}

func formatAPIError(statusCode int, body []byte) error {
	var response apiErrorResponse

	if err := json.Unmarshal(body, &response); err == nil {
		message := response.Message
		if message == "" {
			message = response.Error
		}

		if message != "" {
			return fmt.Errorf("GitLab API returned HTTP %d: %s", statusCode, message)
		}
	}

	return fmt.Errorf("GitLab API returned HTTP %d", statusCode)
}

func (c *HTTPClient) latestCommitSHA(ctx context.Context) (string, error) {
	endpoint := c.projectEndpoint("repository/commits")

	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return "", err
	}

	query := request.URL.Query()
	query.Set("ref_name", c.branch)
	query.Set("per_page", "1")
	request.URL.RawQuery = query.Encode()

	body, _, err := c.do(request)
	if err != nil {
		return "", fmt.Errorf("resolve GitLab branch commit: %w", err)
	}

	var commits []commitResponse
	if err := json.Unmarshal(body, &commits); err != nil {
		return "", fmt.Errorf("decode GitLab commits response: %w", err)
	}

	if len(commits) == 0 || strings.TrimSpace(commits[0].ID) == "" {
		return "", fmt.Errorf("GitLab branch %q has no commits", c.branch)
	}

	return strings.TrimSpace(commits[0].ID), nil
}

func (c *HTTPClient) loadFileAtRef(
	ctx context.Context,
	filePath string,
	ref string,
) ([]byte, error) {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return nil, err
	}

	escapedFilePath := url.PathEscape(filePath)
	endpoint := c.projectEndpoint(
		"repository/files/" + escapedFilePath,
	)

	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return nil, err
	}

	query := request.URL.Query()
	query.Set("ref", ref)
	request.URL.RawQuery = query.Encode()

	body, _, err := c.do(request)
	if err != nil {
		return nil, err
	}

	var file fileResponse
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("decode GitLab file response: %w", err)
	}

	if file.Encoding != "base64" {
		return nil, fmt.Errorf(
			"unsupported GitLab file encoding %q",
			file.Encoding,
		)
	}

	data, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(file.Content),
	)
	if err != nil {
		return nil, fmt.Errorf("decode GitLab file content: %w", err)
	}

	return data, nil
}

func (c *HTTPClient) listAccessFilesAtRef(
	ctx context.Context,
	ref string,
) ([]string, error) {
	endpoint := c.projectEndpoint("repository/tree")

	var files []string
	page := "1"

	for {
		request, err := c.newRequest(ctx, http.MethodGet, endpoint)
		if err != nil {
			return nil, err
		}

		query := request.URL.Query()
		query.Set("path", "access")
		query.Set("ref", ref)
		query.Set("per_page", "100")
		query.Set("page", page)
		request.URL.RawQuery = query.Encode()

		body, headers, err := c.do(request)
		if err != nil {
			return nil, fmt.Errorf("list GitLab access files: %w", err)
		}

		var entries []treeEntry
		if err := json.Unmarshal(body, &entries); err != nil {
			return nil, fmt.Errorf("decode GitLab repository tree: %w", err)
		}

		if entries == nil {
			return nil, fmt.Errorf("GitLab repository tree response must be an array")
		}

		for _, entry := range entries {
			if entry.Type != "blob" {
				continue
			}

			if entry.Name == "" ||
				entry.Name == "." ||
				entry.Name == ".." ||
				strings.ContainsAny(entry.Name, `/\`) {
				return nil, fmt.Errorf("invalid GitLab access file name %q", entry.Name)
			}

			expectedPath := "access/" + entry.Name
			if entry.Path != expectedPath {
				return nil, fmt.Errorf(
					"unexpected GitLab access file path %q",
					entry.Path,
				)
			}

			if !strings.EqualFold(path.Ext(entry.Name), ".yaml") {
				continue
			}

			files = append(files, entry.Path)
		}

		nextPage := strings.TrimSpace(headers.Get("X-Next-Page"))
		if nextPage == "" {
			break
		}

		if nextPage == page {
			return nil, fmt.Errorf("GitLab pagination did not advance")
		}

		page = nextPage
	}

	sort.Strings(files)
	return files, nil
}

// validateRepositoryFilePath validates a repository-relative file path.
// It intentionally allows root-level files such as inventory.yaml.
func validateRepositoryFilePath(filePath string) error {
	if filePath == "" {
		return fmt.Errorf("repository file path is required")
	}

	if strings.Contains(filePath, "\\") {
		return fmt.Errorf("repository file path must use forward slashes")
	}

	if strings.HasPrefix(filePath, "/") {
		return fmt.Errorf("absolute repository file paths are not allowed")
	}

	parts := strings.Split(filePath, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid repository file path")
		}
	}

	return nil
}

func validateAccessFilePath(filePath string) error {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return err
	}

	parts := strings.Split(filePath, "/")
	if len(parts) < 2 || parts[0] != "access" {
		return fmt.Errorf("access file must be located under access/")
	}

	return nil
}
