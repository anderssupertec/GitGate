package bitbucket

import (
	"context"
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
	bitbucketAPIURL = "https://api.bitbucket.org/2.0"
	bitbucketHost   = "bitbucket.org"
	bitbucketAgent  = "GitGate"
	maxResponseSize = 2 * 1024 * 1024
)

type HTTPClient struct {
	workspace string
	repo      string
	branch    string
	token     string
	apiURL    string
	client    *http.Client
}

type commitPage struct {
	Values []commitEntry `json:"values"`
}

type commitEntry struct {
	Hash string `json:"hash"`
}

type sourcePage struct {
	Next   string        `json:"next"`
	Values []sourceEntry `json:"values"`
}

type sourceEntry struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

type apiErrorResponse struct {
	Error struct {
		Message string `json:"message"`
	} `json:"error"`
}

func NewHTTPClient(
	repositoryURL string,
	branch string,
	token string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(repositoryURL))
	if err != nil {
		return nil, fmt.Errorf("parse Bitbucket repository URL: %w", err)
	}

	if parsed.Scheme != "https" ||
		!strings.EqualFold(parsed.Hostname(), bitbucketHost) ||
		parsed.User != nil ||
		parsed.Port() != "" ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid Bitbucket Cloud repository URL")
	}

	repositoryPath := strings.Trim(parsed.EscapedPath(), "/")
	if repositoryPath == "" {
		return nil, fmt.Errorf("Bitbucket repository path is required")
	}

	decodedPath, err := url.PathUnescape(repositoryPath)
	if err != nil {
		return nil, fmt.Errorf("decode Bitbucket repository path: %w", err)
	}

	parts := strings.Split(decodedPath, "/")
	if len(parts) != 2 {
		return nil, fmt.Errorf(
			"Bitbucket Cloud repository URL must use /workspace/repository format",
		)
	}

	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("invalid Bitbucket repository path")
		}
	}

	workspace := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")
	if workspace == "" || repo == "" {
		return nil, fmt.Errorf("Bitbucket workspace and repository are required")
	}

	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil, fmt.Errorf("Bitbucket branch is required")
	}

	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("Bitbucket token is required")
	}

	if strings.ContainsRune(token, '\x00') {
		return nil, fmt.Errorf("Bitbucket token contains an invalid character")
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
		workspace: workspace,
		repo:      repo,
		branch:    branch,
		token:     token,
		apiURL:    bitbucketAPIURL,
		client:    &safeClient,
	}, nil
}

// NewHTTPClientFromCredentialForBranch creates a Bitbucket Cloud client
// using the provider-specific runtime credential.
func NewHTTPClientFromCredentialForBranch(
	repositoryURL string,
	branch string,
	httpClient *http.Client,
) (*HTTPClient, error) {
	token, err := credentials.ReadRepositoryRuntimeToken("bitbucket")
	if err != nil {
		return nil, fmt.Errorf("load Bitbucket runtime credential: %w", err)
	}

	return NewHTTPClient(repositoryURL, branch, token, httpClient)
}

func (c *HTTPClient) repositoryEndpoint(resource string) string {
	return strings.TrimRight(c.apiURL, "/") +
		"/repositories/" + url.PathEscape(c.workspace) +
		"/" + url.PathEscape(c.repo) +
		"/" + strings.TrimLeft(resource, "/")
}

func (c *HTTPClient) newRequest(
	ctx context.Context,
	endpoint string,
) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create Bitbucket request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("User-Agent", bitbucketAgent)

	return request, nil
}

func (c *HTTPClient) do(request *http.Request) ([]byte, error) {
	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Bitbucket request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read Bitbucket response: %w", err)
	}

	if len(body) > maxResponseSize {
		return nil, fmt.Errorf("Bitbucket response exceeds the size limit")
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, formatAPIError(response.StatusCode, body)
	}

	return body, nil
}

func formatAPIError(statusCode int, body []byte) error {
	var response apiErrorResponse

	if err := json.Unmarshal(body, &response); err == nil &&
		response.Error.Message != "" {
		return fmt.Errorf(
			"Bitbucket API returned HTTP %d: %s",
			statusCode,
			response.Error.Message,
		)
	}

	return fmt.Errorf("Bitbucket API returned HTTP %d", statusCode)
}

func (c *HTTPClient) latestCommitSHA(ctx context.Context) (string, error) {
	endpoint := c.repositoryEndpoint(
		"commits/" + url.PathEscape(c.branch),
	)

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("build Bitbucket commits URL: %w", err)
	}

	query := parsed.Query()
	query.Set("pagelen", "1")
	parsed.RawQuery = query.Encode()

	request, err := c.newRequest(ctx, parsed.String())
	if err != nil {
		return "", err
	}

	body, err := c.do(request)
	if err != nil {
		return "", fmt.Errorf("resolve Bitbucket branch commit: %w", err)
	}

	var page commitPage
	if err := json.Unmarshal(body, &page); err != nil {
		return "", fmt.Errorf("decode Bitbucket commits response: %w", err)
	}

	if len(page.Values) == 0 || strings.TrimSpace(page.Values[0].Hash) == "" {
		return "", fmt.Errorf("Bitbucket branch %q has no commits", c.branch)
	}

	return strings.TrimSpace(page.Values[0].Hash), nil
}

func (c *HTTPClient) loadFileAtRef(
	ctx context.Context,
	filePath string,
	ref string,
) ([]byte, error) {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return nil, err
	}

	endpoint := c.repositoryEndpoint(
		"src/" + url.PathEscape(ref) + "/" + escapeRepositoryPath(filePath),
	)

	request, err := c.newRequest(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	body, err := c.do(request)
	if err != nil {
		return nil, fmt.Errorf("load Bitbucket file %q: %w", filePath, err)
	}

	return body, nil
}

func (c *HTTPClient) listAccessFilesAtRef(
	ctx context.Context,
	ref string,
) ([]string, error) {
	endpoint := c.repositoryEndpoint(
		"src/" + url.PathEscape(ref) + "/access",
	)

	var files []string
	seenPages := make(map[string]struct{})

	for endpoint != "" {
		if _, exists := seenPages[endpoint]; exists {
			return nil, fmt.Errorf("Bitbucket pagination did not advance")
		}
		seenPages[endpoint] = struct{}{}

		request, err := c.newRequest(ctx, endpoint)
		if err != nil {
			return nil, err
		}

		body, err := c.do(request)
		if err != nil {
			return nil, fmt.Errorf("list Bitbucket access files: %w", err)
		}

		var page sourcePage
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decode Bitbucket source response: %w", err)
		}

		if page.Values == nil {
			return nil, fmt.Errorf("Bitbucket source response is missing entries")
		}

		for _, entry := range page.Values {
			if entry.Type != "commit_file" && entry.Type != "file" {
				continue
			}

			name, ok := accessFileName(entry.Path)
			if !ok || !strings.EqualFold(path.Ext(name), ".yaml") {
				continue
			}

			files = append(files, "access/"+name)
		}

		if page.Next == "" {
			break
		}

		next, err := c.validateNextPageURL(page.Next)
		if err != nil {
			return nil, err
		}
		endpoint = next
	}

	sort.Strings(files)
	return files, nil
}

func (c *HTTPClient) validateNextPageURL(rawURL string) (string, error) {
	next, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse Bitbucket pagination URL: %w", err)
	}

	base, err := url.Parse(c.apiURL)
	if err != nil {
		return "", fmt.Errorf("parse Bitbucket API URL: %w", err)
	}

	if next.Scheme != "https" ||
		!strings.EqualFold(next.Host, base.Host) ||
		next.User != nil ||
		next.Fragment != "" ||
		!strings.HasPrefix(
			next.EscapedPath(),
			"/2.0/repositories/"+url.PathEscape(c.workspace)+"/"+url.PathEscape(c.repo)+"/",
		) {
		return "", fmt.Errorf("Bitbucket returned an invalid pagination URL")
	}

	return next.String(), nil
}

func escapeRepositoryPath(filePath string) string {
	parts := strings.Split(filePath, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func accessFileName(filePath string) (string, bool) {
	if !strings.HasPrefix(filePath, "access/") {
		return "", false
	}

	name := strings.TrimPrefix(filePath, "access/")
	if name == "" ||
		name == "." ||
		name == ".." ||
		strings.ContainsAny(name, `/\`) {
		return "", false
	}

	return name, true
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