package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
)

type accessDirectoryEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
}

// ListAccessFiles returns YAML access files from the access directory.
func (c *HTTPClient) ListAccessFiles(ctx context.Context) ([]string, error) {
	return c.listAccessFiles(ctx, "")
}

func (c *HTTPClient) listAccessFilesAtRef(
	ctx context.Context,
	ref string,
) ([]string, error) {
	return c.listAccessFiles(ctx, ref)
}

func (c *HTTPClient) listAccessFiles(
	ctx context.Context,
	ref string,
) ([]string, error) {
	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository) +
		"/contents/access"

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create GitHub directory request: %w", err)
	}

	if ref != "" {
		query := request.URL.Query()
		query.Set("ref", ref)
		request.URL.RawQuery = query.Encode()
	}

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("GitHub directory request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, fmt.Errorf("read GitHub directory response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return nil, formatAPIError(response.StatusCode, body)
	}

	var entries []accessDirectoryEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("decode GitHub access directory: %w", err)
	}

	if entries == nil {
		return nil, fmt.Errorf("GitHub access directory response must be a JSON array")
	}

	files := make([]string, 0, len(entries))

	for _, entry := range entries {
		if entry.Type != "file" {
			continue
		}

		if entry.Name == "" ||
			entry.Name == "." ||
			entry.Name == ".." ||
			strings.ContainsAny(entry.Name, `/\`) {
			return nil, fmt.Errorf("invalid access file name %q", entry.Name)
		}

		expectedPath := "access/" + entry.Name
		if entry.Path != expectedPath {
			return nil, fmt.Errorf("unexpected access file path %q", entry.Path)
		}

		if !strings.EqualFold(path.Ext(entry.Name), ".yaml") {
			continue
		}

		files = append(files, entry.Path)
	}

	sort.Strings(files)

	return files, nil
}
