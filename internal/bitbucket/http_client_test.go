package bitbucket

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestClient(t *testing.T, handler http.Handler) (*HTTPClient, *httptest.Server) {
	t.Helper()

	server := httptest.NewTLSServer(handler)

	client, err := NewHTTPClient(
		"https://bitbucket.org/group/project.git",
		"main",
		"test-token",
		server.Client(),
	)
	if err != nil {
		server.Close()
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	client.apiURL = server.URL + "/2.0"
	return client, server
}

func TestNewHTTPClient(t *testing.T) {
	client, err := NewHTTPClient(
		"https://bitbucket.org/workspace/repository.git",
		"main",
		"token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.workspace != "workspace" {
		t.Errorf("workspace = %q, want workspace", client.workspace)
	}
	if client.repo != "repository" {
		t.Errorf("repo = %q, want repository", client.repo)
	}
	if client.branch != "main" {
		t.Errorf("branch = %q, want main", client.branch)
	}
	if client.token != "token" {
		t.Errorf("token = %q, want token", client.token)
	}
	if client.apiURL != bitbucketAPIURL {
		t.Errorf("apiURL = %q, want %q", client.apiURL, bitbucketAPIURL)
	}
	if client.client == nil {
		t.Fatal("HTTP client is nil")
	}
}

func TestNewHTTPClientWithoutGitSuffix(t *testing.T) {
	client, err := NewHTTPClient(
		"https://bitbucket.org/workspace/repository",
		"main",
		"token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}
	if client.repo != "repository" {
		t.Errorf("repo = %q, want repository", client.repo)
	}
}

func TestNewHTTPClientRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name          string
		repositoryURL string
		branch        string
		token         string
	}{
		{"invalid URL", "://invalid", "main", "token"},
		{"HTTP is rejected", "http://bitbucket.org/workspace/repository", "main", "token"},
		{"wrong host", "https://example.com/workspace/repository", "main", "token"},
		{"credentials in URL", "https://user:password@bitbucket.org/workspace/repository", "main", "token"},
		{"custom port", "https://bitbucket.org:8443/workspace/repository", "main", "token"},
		{"query string", "https://bitbucket.org/workspace/repository?foo=bar", "main", "token"},
		{"fragment", "https://bitbucket.org/workspace/repository#fragment", "main", "token"},
		{"missing workspace", "https://bitbucket.org/repository", "main", "token"},
		{"too many path components", "https://bitbucket.org/workspace/repository/extra", "main", "token"},
		{"empty repository", "https://bitbucket.org/workspace/", "main", "token"},
		{"encoded slash in workspace", "https://bitbucket.org/work%2Fspace/repository", "main", "token"},
		{"empty branch", "https://bitbucket.org/workspace/repository", " ", "token"},
		{"empty token", "https://bitbucket.org/workspace/repository", "main", " "},
		{"token contains null byte", "https://bitbucket.org/workspace/repository", "main", "token\x00invalid"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewHTTPClient(
				test.repositoryURL,
				test.branch,
				test.token,
				nil,
			)
			if err == nil {
				t.Fatal("NewHTTPClient() error = nil, want error")
			}
		})
	}
}

func TestNewHTTPClientDisablesRedirects(t *testing.T) {
	redirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return nil
		},
	}

	client, err := NewHTTPClient(
		"https://bitbucket.org/workspace/repository",
		"main",
		"token",
		redirectClient,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	if err := client.client.CheckRedirect(request, nil); err != http.ErrUseLastResponse {
		t.Errorf("CheckRedirect() error = %v, want %v", err, http.ErrUseLastResponse)
	}
}

func TestNewRequestSetsHeaders(t *testing.T) {
	client, err := NewHTTPClient(
		"https://bitbucket.org/workspace/repository",
		"main",
		"secret-token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	request, err := client.newRequest(
		context.Background(),
		"https://api.bitbucket.org/2.0/test",
	)
	if err != nil {
		t.Fatalf("newRequest() error = %v", err)
	}

	if request.Method != http.MethodGet {
		t.Errorf("method = %q, want GET", request.Method)
	}
	if got := request.Header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q, want application/json", got)
	}
	if got := request.Header.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("Authorization = %q, want Bearer secret-token", got)
	}
	if got := request.Header.Get("User-Agent"); got != bitbucketAgent {
		t.Errorf("User-Agent = %q, want %q", got, bitbucketAgent)
	}
}

func TestLatestCommitSHA(t *testing.T) {
	var receivedPath, receivedQuery, receivedAuthorization string

	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		receivedPath = request.URL.Path
		receivedQuery = request.URL.Query().Get("pagelen")
		receivedAuthorization = request.Header.Get("Authorization")

		writer.Header().Set("Content-Type", "application/json")
		fmt.Fprint(writer, `{"values":[{"hash":"abc123"}]}`)
	}))
	defer server.Close()

	sha, err := client.latestCommitSHA(context.Background())
	if err != nil {
		t.Fatalf("latestCommitSHA() error = %v", err)
	}
	if sha != "abc123" {
		t.Errorf("SHA = %q, want abc123", sha)
	}
	if want := "/2.0/repositories/group/project/commits/main"; receivedPath != want {
		t.Errorf("request path = %q, want %q", receivedPath, want)
	}
	if receivedQuery != "1" {
		t.Errorf("pagelen = %q, want 1", receivedQuery)
	}
	if receivedAuthorization != "Bearer test-token" {
		t.Errorf("Authorization = %q, want Bearer test-token", receivedAuthorization)
	}
}

func TestLatestCommitSHARejectsEmptyResponse(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprint(writer, `{"values":[]}`)
	}))
	defer server.Close()

	if _, err := client.latestCommitSHA(context.Background()); err == nil {
		t.Fatal("latestCommitSHA() error = nil, want error")
	}
}

func TestLatestCommitSHARejectsInvalidResponse(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprint(writer, `{invalid`)
	}))
	defer server.Close()

	if _, err := client.latestCommitSHA(context.Background()); err == nil {
		t.Fatal("latestCommitSHA() error = nil, want error")
	}
}

func TestLoadFileAtRef(t *testing.T) {
	var receivedPath, receivedAuthorization string

	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		receivedPath = request.URL.EscapedPath()
		receivedAuthorization = request.Header.Get("Authorization")
		fmt.Fprint(writer, "inventory-content")
	}))
	defer server.Close()

	content, err := client.loadFileAtRef(
		context.Background(),
		"inventory.yaml",
		"abc123",
	)
	if err != nil {
		t.Fatalf("loadFileAtRef() error = %v", err)
	}
	if string(content) != "inventory-content" {
		t.Errorf("content = %q, want inventory-content", content)
	}

	wantPath := "/2.0/repositories/group/project/src/abc123/inventory.yaml"
	if receivedPath != wantPath {
		t.Errorf("request path = %q, want %q", receivedPath, wantPath)
	}
	if receivedAuthorization != "Bearer test-token" {
		t.Errorf("Authorization = %q, want Bearer test-token", receivedAuthorization)
	}
}

func TestLoadFileAtRefEscapesPath(t *testing.T) {
	var receivedPath string

	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		receivedPath = request.URL.EscapedPath()
		fmt.Fprint(writer, "content")
	}))
	defer server.Close()

	_, err := client.loadFileAtRef(
		context.Background(),
		"config files/inventory #1.yaml",
		"abc123",
	)
	if err != nil {
		t.Fatalf("loadFileAtRef() error = %v", err)
	}

	want := "/2.0/repositories/group/project/src/abc123/config%20files/inventory%20%231.yaml"
	if receivedPath != want {
		t.Errorf("request path = %q, want %q", receivedPath, want)
	}
}

func TestLoadFileAtRefRejectsInvalidPath(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		t.Error("unexpected HTTP request")
	}))
	defer server.Close()

	tests := []struct {
		name string
		path string
	}{
		{"empty path", ""},
		{"absolute path", "/inventory.yaml"},
		{"backslash", `access\inventory.yaml`},
		{"parent directory", "../inventory.yaml"},
		{"current directory", "./inventory.yaml"},
		{"empty component", "access//inventory.yaml"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := client.loadFileAtRef(
				context.Background(),
				test.path,
				"abc123",
			)
			if err == nil {
				t.Fatal("loadFileAtRef() error = nil, want error")
			}
		})
	}
}

func TestListAccessFilesAtRef(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		if request.URL.Path != "/2.0/repositories/group/project/src/abc123/access" {
			t.Errorf("unexpected request path: %q", request.URL.Path)
		}

		fmt.Fprint(writer, `{
			"values": [
				{"type":"commit_file","path":"access/beta.yaml"},
				{"type":"commit_file","path":"access/alpha.yaml"},
				{"type":"commit_file","path":"access/ignored.txt"},
				{"type":"commit_directory","path":"access/nested"},
				{"type":"commit_file","path":"other/file.yaml"}
			]
		}`)
	}))
	defer server.Close()

	files, err := client.listAccessFilesAtRef(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("listAccessFilesAtRef() error = %v", err)
	}

	want := []string{"access/alpha.yaml", "access/beta.yaml"}
	if len(files) != len(want) {
		t.Fatalf("files = %v, want %v", files, want)
	}
	for i := range want {
		if files[i] != want[i] {
			t.Errorf("files[%d] = %q, want %q", i, files[i], want[i])
		}
	}
}

func TestListAccessFilesAtRefPaginates(t *testing.T) {
	var server *httptest.Server
	requestCount := 0

	handler := http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		requestCount++

		if request.URL.Query().Get("page") == "2" {
			fmt.Fprint(writer, `{
				"values": [
					{"type":"commit_file","path":"access/second.yaml"}
				]
			}`)
			return
		}

		if request.URL.Path != "/2.0/repositories/group/project/src/abc123/access" {
			t.Errorf("unexpected request path: %q", request.URL.Path)
		}

		fmt.Fprintf(writer, `{
			"values": [
				{"type":"commit_file","path":"access/first.yaml"}
			],
			"next": "%s/2.0/repositories/group/project/src/abc123/access?page=2"
		}`, server.URL)
	})

	client, testServer := newTestClient(t, handler)
	server = testServer
	defer server.Close()

	files, err := client.listAccessFilesAtRef(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("listAccessFilesAtRef() error = %v", err)
	}

	want := []string{"access/first.yaml", "access/second.yaml"}
	if len(files) != len(want) {
		t.Fatalf("files = %v, want %v", files, want)
	}
	for i := range want {
		if files[i] != want[i] {
			t.Errorf("files[%d] = %q, want %q", i, files[i], want[i])
		}
	}
	if requestCount != 2 {
		t.Errorf("request count = %d, want 2", requestCount)
	}
}

func TestListAccessFilesAtRefRejectsExternalPaginationURL(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprint(writer, `{
			"values": [],
			"next": "https://example.com/2.0/repositories/group/project/access?page=2"
		}`)
	}))
	defer server.Close()

	if _, err := client.listAccessFilesAtRef(context.Background(), "abc123"); err == nil {
		t.Fatal("listAccessFilesAtRef() error = nil, want error")
	}
}

func TestListAccessFilesAtRefRejectsPaginationOutsideRepository(t *testing.T) {
	var server *httptest.Server

	client, testServer := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprintf(writer, `{
			"values": [],
			"next": "%s/2.0/repositories/group/another-repository/src/access?page=2"
		}`, server.URL)
	}))
	server = testServer
	defer server.Close()

	if _, err := client.listAccessFilesAtRef(context.Background(), "abc123"); err == nil {
		t.Fatal("listAccessFilesAtRef() error = nil, want error")
	}
}

func TestListAccessFilesAtRefRejectsMissingEntries(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprint(writer, `{}`)
	}))
	defer server.Close()

	if _, err := client.listAccessFilesAtRef(context.Background(), "abc123"); err == nil {
		t.Fatal("listAccessFilesAtRef() error = nil, want error")
	}
}

func TestListAccessFilesAtRefRejectsRepeatedPage(t *testing.T) {
	var server *httptest.Server

	client, testServer := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprintf(writer, `{
			"values": [],
			"next": "%s/2.0/repositories/group/project/src/abc123/access"
		}`, server.URL)
	}))
	server = testServer
	defer server.Close()

	if _, err := client.listAccessFilesAtRef(context.Background(), "abc123"); err == nil {
		t.Fatal("listAccessFilesAtRef() error = nil, want error")
	}
}

func TestValidateNextPageURL(t *testing.T) {
	client := &HTTPClient{
		workspace: "group",
		repo:      "project",
		apiURL:    "https://api.bitbucket.org/2.0",
	}

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{
			name: "valid URL",
			url:  "https://api.bitbucket.org/2.0/repositories/group/project/src/abc123/access?page=2",
		},
		{
			name:    "HTTP URL",
			url:     "http://api.bitbucket.org/2.0/repositories/group/project/access",
			wantErr: true,
		},
		{
			name:    "external host",
			url:     "https://example.com/2.0/repositories/group/project/access",
			wantErr: true,
		},
		{
			name:    "different repository",
			url:     "https://api.bitbucket.org/2.0/repositories/group/another/access",
			wantErr: true,
		},
		{
			name:    "wrong API path",
			url:     "https://api.bitbucket.org/other/repositories/group/project/access",
			wantErr: true,
		},
		{
			name:    "URL credentials",
			url:     "https://user@api.bitbucket.org/2.0/repositories/group/project/access",
			wantErr: true,
		},
		{
			name:    "fragment",
			url:     "https://api.bitbucket.org/2.0/repositories/group/project/access#fragment",
			wantErr: true,
		},
		{
			name:    "invalid URL",
			url:     "://invalid",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := client.validateNextPageURL(test.url)
			if test.wantErr && err == nil {
				t.Fatal("validateNextPageURL() error = nil, want error")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("validateNextPageURL() error = %v", err)
			}
		})
	}
}

func TestFormatAPIError(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		want       string
	}{
		{
			name:       "structured error",
			statusCode: http.StatusNotFound,
			body:       `{"error":{"message":"Repository not found"}}`,
			want:       "Bitbucket API returned HTTP 404: Repository not found",
		},
		{
			name:       "unstructured error",
			statusCode: http.StatusInternalServerError,
			body:       "internal error",
			want:       "Bitbucket API returned HTTP 500",
		},
		{
			name:       "empty error",
			statusCode: http.StatusUnauthorized,
			body:       `{}`,
			want:       "Bitbucket API returned HTTP 401",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := formatAPIError(test.statusCode, []byte(test.body))
			if err == nil {
				t.Fatal("formatAPIError() = nil, want error")
			}
			if err.Error() != test.want {
				t.Errorf("error = %q, want %q", err.Error(), test.want)
			}
		})
	}
}

func TestDoRejectsOversizedResponse(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		fmt.Fprint(writer, strings.Repeat("x", maxResponseSize+1))
	}))
	defer server.Close()

	request, err := client.newRequest(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("newRequest() error = %v", err)
	}

	_, err = client.do(request)
	if err == nil {
		t.Fatal("do() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "exceeds the size limit") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDoReturnsHTTPError(t *testing.T) {
	client, server := newTestClient(t, http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		writer.WriteHeader(http.StatusNotFound)
		fmt.Fprint(writer, `{"error":{"message":"Not found"}}`)
	}))
	defer server.Close()

	request, err := client.newRequest(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("newRequest() error = %v", err)
	}

	_, err = client.do(request)
	if err == nil {
		t.Fatal("do() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "Not found") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestAccessFileName(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantName string
		wantOK   bool
	}{
		{"valid YAML", "access/team.yaml", "team.yaml", true},
		{"valid uppercase extension", "access/team.YAML", "team.YAML", true},
		{"wrong directory", "other/team.yaml", "", false},
		{"empty name", "access/", "", false},
		{"nested path", "access/nested/team.yaml", "", false},
		{"backslash", `access\team.yaml`, "", false},
		{"current directory", "access/.", "", false},
		{"parent directory", "access/..", "", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, ok := accessFileName(test.path)
			if ok != test.wantOK {
				t.Fatalf("accessFileName() ok = %v, want %v", ok, test.wantOK)
			}
			if name != test.wantName {
				t.Errorf("accessFileName() name = %q, want %q", name, test.wantName)
			}
		})
	}
}

func TestValidateRepositoryFilePath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"valid path", "access/team.yaml", false},
		{"valid nested path", "config/access/team.yaml", false},
		{"empty path", "", true},
		{"absolute path", "/access/team.yaml", true},
		{"backslash", `access\team.yaml`, true},
		{"parent directory", "access/../team.yaml", true},
		{"current directory", "access/./team.yaml", true},
		{"empty component", "access//team.yaml", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateRepositoryFilePath(test.path)
			if test.wantErr && err == nil {
				t.Fatal("validateRepositoryFilePath() error = nil, want error")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("validateRepositoryFilePath() error = %v", err)
			}
		})
	}
}

func TestValidateAccessFilePath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"valid access file", "access/team.yaml", false},
		{"valid nested access file", "access/nested/team.yaml", false},
		{"wrong directory", "config/team.yaml", true},
		{"directory only", "access", true},
		{"empty path", "", true},
		{"parent directory", "access/../team.yaml", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateAccessFilePath(test.path)
			if test.wantErr && err == nil {
				t.Fatal("validateAccessFilePath() error = nil, want error")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("validateAccessFilePath() error = %v", err)
			}
		})
	}
}
