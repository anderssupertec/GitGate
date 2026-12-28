package forgejo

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
	forgejoUserAgent = "GitGate"
	maxResponseSize  = 2 * 1024 * 1024
	treePageSize     = 100
)

type HTTPClient struct {
	owner  string
	repo   string
	branch string
	token  string
	apiURL string
	client *http.Client
}

type commitResponse struct {
	SHA string `json:"sha"`
}

type fileResponse struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

type treeResponse struct {
	Truncated bool        `json:"truncated"`
	Tree      []treeEntry `json:"tree"`
}

type treeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type apiErrorResponse struct {
	Message string `json:"message"`
}

func NewHTTPClient(
	repositoryURL string,
	branch string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(repositoryURL))
	if err != nil {
		return nil, fmt.Errorf("parse Forgejo repository URL: %w", err)
	}

	if (parsed.Scheme != "https" && parsed.Scheme != "http") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid Forgejo repository URL")
	}

	repositoryPath := strings.Trim(parsed.EscapedPath(), "/")
	if repositoryPath == "" {
		return nil, fmt.Errorf("Forgejo repository path is required")
	}

	decodedPath, err := url.PathUnescape(repositoryPath)
	if err != nil {
		return nil, fmt.Errorf("decode Forgejo repository path: %w", err)
	}

	parts := strings.Split(decodedPath, "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf(
			"Forgejo repository URL must include an owner and repository",
		)
	}

	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid Forgejo repository path")
		}
	}

	owner := parts[len(parts)-2]
	repo := strings.TrimSuffix(parts[len(parts)-1], ".git")
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("Forgejo owner and repository are required")
	}

	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, fmt.Errorf("Forgejo branch is required")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("Forgejo token is required")
	}

	if strings.ContainsRune(token, '\x00') {
		return nil, fmt.Errorf("Forgejo token contains an invalid character")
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

	prefix := parts[:len(parts)-2]
	apiPath := ""
	if len(prefix) > 0 {
		for _, part := range prefix {
			apiPath += "/" + url.PathEscape(part)
		}
	}
	apiURL := parsed.Scheme + "://" + parsed.Host + apiPath + "/api/v1"

	return &HTTPClient{
		owner:  owner,
		repo:   repo,
		branch: branch,
		token:  token,
		apiURL: apiURL,
		client: &safeClient,
	}, nil
}

// NewHTTPClientFromCredentialForBranch creates a Forgejo client
// using the provider-specific runtime credential.
func NewHTTPClientFromCredentialForBranch(
	repositoryURL string,
	branch string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	token, err := credentials.ReadRepositoryRuntimeToken("forgejo")
	if err != nil {
		return nil, fmt.Errorf("load Forgejo runtime credential: %w", err)
	}

	return NewHTTPClient(repositoryURL, branch, token, httpClient)
}

func (c *HTTPClient) repositoryEndpoint(resource string) string {
	return strings.TrimRight(c.apiURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repo) +
		"/" + strings.TrimLeft(resource, "/")
}

func (c *HTTPClient) newRequest(
	ctx context.Context,
	method string,
	endpoint string,
) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create Forgejo request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "token "+c.token)
	request.Header.Set("User-Agent", forgejoUserAgent)

	return request, nil
}

func (c *HTTPClient) do(request *http.Request) ([]byte, error) {
	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Forgejo request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read Forgejo response: %w", err)
	}

	if len(body) > maxResponseSize {
		return nil, fmt.Errorf("Forgejo response exceeds the size limit")
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, formatAPIError(response.StatusCode, body)
	}

	return body, nil
}

func formatAPIError(statusCode int, body []byte) error {
	var response apiErrorResponse

	if err := json.Unmarshal(body, &response); err == nil &&
		response.Message != "" {
		return fmt.Errorf(
			"Forgejo API returned HTTP %d: %s",
			statusCode,
			response.Message,
		)
	}

	return fmt.Errorf("Forgejo API returned HTTP %d", statusCode)
}

func (c *HTTPClient) latestCommitSHA(ctx context.Context) (string, error) {
	endpoint := c.repositoryEndpoint("commits")

	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return "", err
	}

	query := request.URL.Query()
	query.Set("sha", c.branch)
	query.Set("limit", "1")
	request.URL.RawQuery = query.Encode()

	body, err := c.do(request)
	if err != nil {
		return "", fmt.Errorf("resolve Forgejo branch commit: %w", err)
	}

	var commits []commitResponse
	if err := json.Unmarshal(body, &commits); err != nil {
		return "", fmt.Errorf("decode Forgejo commits response: %w", err)
	}

	if len(commits) == 0 || strings.TrimSpace(commits[0].SHA) == "" {
		return "", fmt.Errorf("Forgejo branch %q has no commits", c.branch)
	}

	return strings.TrimSpace(commits[0].SHA), nil
}

func (c *HTTPClient) loadFileAtRef(
	ctx context.Context,
	filePath string,
	ref string,
) ([]byte, error) {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return nil, err
	}

	escapedParts := make([]string, 0, 4)
	for _, part := range strings.Split(filePath, "/") {
		escapedParts = append(escapedParts, url.PathEscape(part))
	}

	endpoint := c.repositoryEndpoint(
		"contents/" + strings.Join(escapedParts, "/"),
	)

	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return nil, err
	}

	query := request.URL.Query()
	query.Set("ref", ref)
	request.URL.RawQuery = query.Encode()

	body, err := c.do(request)
	if err != nil {
		return nil, err
	}

	var file fileResponse
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("decode Forgejo file response: %w", err)
	}

	if file.Type != "file" {
		return nil, fmt.Errorf("Forgejo path %q is not a file", filePath)
	}

	if file.Encoding != "base64" {
		return nil, fmt.Errorf(
			"unsupported Forgejo file encoding %q",
			file.Encoding,
		)
	}

	data, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(file.Content),
	)
	if err != nil {
		return nil, fmt.Errorf("decode Forgejo file content: %w", err)
	}

	return data, nil
}

func (c *HTTPClient) listAccessFilesAtRef(
	ctx context.Context,
	ref string,
) ([]string, error) {
	endpoint := c.repositoryEndpoint("git/trees/" + url.PathEscape(ref))

	var files []string

	for page := 1; ; page++ {
		request, err := c.newRequest(ctx, http.MethodGet, endpoint)
		if err != nil {
			return nil, err
		}

		query := request.URL.Query()
		query.Set("recursive", "true")
		query.Set("per_page", fmt.Sprint(treePageSize))
		query.Set("page", fmt.Sprint(page))
		request.URL.RawQuery = query.Encode()

		body, err := c.do(request)
		if err != nil {
			return nil, fmt.Errorf("list Forgejo repository tree: %w", err)
		}

		var result treeResponse
		if err := json.Unmarshal(body, &result); err != nil {
			return nil, fmt.Errorf("decode Forgejo repository tree: %w", err)
		}

		if result.Tree == nil {
			return nil, fmt.Errorf("Forgejo repository tree response is missing entries")
		}

		for _, entry := range result.Tree {
			if entry.Type != "blob" ||
				!strings.HasPrefix(entry.Path, "access/") {
				continue
			}

			name := strings.TrimPrefix(entry.Path, "access/")
			if name == "" ||
				name == "." ||
				name == ".." ||
				strings.ContainsAny(name, `/\`) {
				continue
			}

			if !strings.EqualFold(path.Ext(name), ".yaml") {
				continue
			}

			files = append(files, entry.Path)
		}

		if !result.Truncated {
			break
		}

		if len(result.Tree) == 0 {
			return nil, fmt.Errorf("Forgejo repository tree pagination did not advance")
		}
	}

	sort.Strings(files)
	return files, nil
}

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
