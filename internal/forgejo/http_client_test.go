package forgejo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestClient(server *httptest.Server) *HTTPClient {
	return &HTTPClient{
		owner:  "test-owner",
		repo:   "test-repo",
		branch: "main",
		token:  "test-token",
		apiURL: server.URL + "/api/v1",
		client: server.Client(),
	}
}

func TestNewHTTPClient(t *testing.T) {
	client, err := NewHTTPClient(
		"https://forgejo.example.com/owner/repository.git",
		"main",
		"test-token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.owner != "owner" {
		t.Fatalf("owner = %q", client.owner)
	}

	if client.repo != "repository" {
		t.Fatalf("repo = %q", client.repo)
	}

	if client.branch != "main" {
		t.Fatalf("branch = %q", client.branch)
	}

	if client.apiURL != "https://forgejo.example.com/api/v1" {
		t.Fatalf("apiURL = %q", client.apiURL)
	}
}

func TestNewHTTPClientWithSubpath(t *testing.T) {
	client, err := NewHTTPClient(
		"https://example.com/forgejo/owner/repository",
		"main",
		"test-token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.apiURL != "https://example.com/forgejo/api/v1" {
		t.Fatalf("apiURL = %q", client.apiURL)
	}
}

func TestNewHTTPClientRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		branch string
		token  string
	}{
		{
			name:   "missing owner",
			url:    "https://forgejo.example.com",
			branch: "main",
			token:  "token",
		},
		{
			name:   "missing repository",
			url:    "https://forgejo.example.com/owner",
			branch: "main",
			token:  "token",
		},
		{
			name:  "missing branch",
			url:   "https://forgejo.example.com/owner/repo",
			token: "token",
		},
		{
			name:   "missing token",
			url:    "https://forgejo.example.com/owner/repo",
			branch: "main",
		},
		{
			name:   "URL credentials",
			url:    "https://user:pass@forgejo.example.com/owner/repo",
			branch: "main",
			token:  "token",
		},
		{
			name:   "URL query",
			url:    "https://forgejo.example.com/owner/repo?x=1",
			branch: "main",
			token:  "token",
		},
		{
			name:   "unsupported scheme",
			url:    "ssh://forgejo.example.com/owner/repo",
			branch: "main",
			token:  "token",
		},
		{
			name:   "invalid path",
			url:    "https://forgejo.example.com/owner/../repo",
			branch: "main",
			token:  "token",
		},
		{
			name:   "invalid token",
			url:    "https://forgejo.example.com/owner/repo",
			branch: "main",
			token:  "token\x00invalid",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewHTTPClient(
				test.url,
				test.branch,
				test.token,
				nil,
			)
			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestForgejoRequestUsesAuthorizationToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Header.Get("Authorization") != "token test-token" {
			t.Errorf(
				"Authorization = %q",
				r.Header.Get("Authorization"),
			)
		}

		if r.Header.Get("User-Agent") != forgejoUserAgent {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}

		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}

		_, _ = fmt.Fprint(w, `[{"sha":"commit-sha"}]`)
	}))
	defer server.Close()

	client := newTestClient(server)

	sha, err := client.latestCommitSHA(context.Background())
	if err != nil {
		t.Fatalf("latestCommitSHA() error = %v", err)
	}

	if sha != "commit-sha" {
		t.Fatalf("SHA = %q", sha)
	}
}

func TestLatestCommitUsesBranch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Path != "/api/v1/repos/test-owner/test-repo/commits" {
			t.Errorf("path = %q", r.URL.Path)
		}

		if r.URL.Query().Get("sha") != "main" {
			t.Errorf("sha = %q", r.URL.Query().Get("sha"))
		}

		if r.URL.Query().Get("limit") != "1" {
			t.Errorf("limit = %q", r.URL.Query().Get("limit"))
		}

		_, _ = fmt.Fprint(w, `[{"sha":"commit-sha"}]`)
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.latestCommitSHA(context.Background())
	if err != nil {
		t.Fatalf("latestCommitSHA() error = %v", err)
	}
}

func TestLatestCommitRejectsEmptyRepository(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.latestCommitSHA(context.Background())
	if err == nil {
		t.Fatal("expected empty repository error")
	}
}

func TestLoadFileAtRef(t *testing.T) {
	const content = "servers: {}\n"

	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.EscapedPath() !=
			"/api/v1/repos/test-owner/test-repo/contents/inventory.yaml" {
			t.Errorf("path = %q", r.URL.EscapedPath())
		}

		if r.URL.Query().Get("ref") != "commit-sha" {
			t.Errorf("ref = %q", r.URL.Query().Get("ref"))
		}

		_ = json.NewEncoder(w).Encode(fileResponse{
			Type:     "file",
			Encoding: "base64",
			Content:  base64.StdEncoding.EncodeToString([]byte(content)),
		})
	}))
	defer server.Close()

	client := newTestClient(server)

	data, err := client.loadFileAtRef(
		context.Background(),
		"inventory.yaml",
		"commit-sha",
	)
	if err != nil {
		t.Fatalf("loadFileAtRef() error = %v", err)
	}

	if string(data) != content {
		t.Fatalf("content = %q", data)
	}
}

func TestLoadNestedFileAtRef(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.EscapedPath() !=
			"/api/v1/repos/test-owner/test-repo/contents/access/alice.yaml" {
			t.Errorf("path = %q", r.URL.EscapedPath())
		}

		_ = json.NewEncoder(w).Encode(fileResponse{
			Type:     "file",
			Encoding: "base64",
			Content: base64.StdEncoding.EncodeToString(
				[]byte("events: []\n"),
			),
		})
	}))
	defer server.Close()

	client := newTestClient(server)

	data, err := client.loadFileAtRef(
		context.Background(),
		"access/alice.yaml",
		"commit-sha",
	)
	if err != nil {
		t.Fatalf("loadFileAtRef() error = %v", err)
	}

	if string(data) != "events: []\n" {
		t.Fatalf("content = %q", data)
	}
}

func TestLoadFileAtRefRejectsNonFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_, _ = fmt.Fprint(w, `{"type":"dir","encoding":"","content":""}`)
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.loadFileAtRef(
		context.Background(),
		"inventory.yaml",
		"commit-sha",
	)
	if err == nil {
		t.Fatal("expected non-file error")
	}
}

func TestListAccessFilesPagination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Query().Get("recursive") != "true" {
			t.Errorf("recursive = %q", r.URL.Query().Get("recursive"))
		}

		if r.URL.Query().Get("per_page") != fmt.Sprint(treePageSize) {
			t.Errorf("per_page = %q", r.URL.Query().Get("per_page"))
		}

		if r.URL.Path !=
			"/api/v1/repos/test-owner/test-repo/git/trees/commit-sha" {
			t.Errorf("path = %q", r.URL.Path)
		}

		switch r.URL.Query().Get("page") {
		case "1":
			entries := make([]treeEntry, 0, treePageSize)
			for i := 0; i < treePageSize; i++ {
				entries = append(entries, treeEntry{
					Path: fmt.Sprintf("access/user-%03d.yaml", i),
					Type: "blob",
				})
			}

			_ = json.NewEncoder(w).Encode(treeResponse{
				Truncated: true,
				Tree:      entries,
			})

		case "2":
			_ = json.NewEncoder(w).Encode(treeResponse{
				Tree: []treeEntry{
					{
						Path: "access/alice.yaml",
						Type: "blob",
					},
				},
			})

		default:
			http.Error(w, "unexpected page", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client := newTestClient(server)

	files, err := client.listAccessFilesAtRef(
		context.Background(),
		"commit-sha",
	)
	if err != nil {
		t.Fatalf("listAccessFilesAtRef() error = %v", err)
	}

	if len(files) != treePageSize+1 {
		t.Fatalf("files count = %d", len(files))
	}

	if files[0] != "access/alice.yaml" {
		t.Fatalf("first file = %q", files[0])
	}
}

func TestListAccessFilesFiltersEntries(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_ = json.NewEncoder(w).Encode(treeResponse{
			Tree: []treeEntry{
				{Path: "inventory.yaml", Type: "blob"},
				{Path: "access", Type: "tree"},
				{Path: "access/alice.yaml", Type: "blob"},
				{Path: "access/notes.txt", Type: "blob"},
				{Path: "access/nested/bob.yaml", Type: "blob"},
			},
		})
	}))
	defer server.Close()

	client := newTestClient(server)

	files, err := client.listAccessFilesAtRef(
		context.Background(),
		"commit-sha",
	)
	if err != nil {
		t.Fatalf("listAccessFilesAtRef() error = %v", err)
	}

	if len(files) != 1 || files[0] != "access/alice.yaml" {
		t.Fatalf("files = %v", files)
	}
}

func TestListAccessFilesRejectsStalledPagination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_ = json.NewEncoder(w).Encode(treeResponse{
			Truncated: true,
			Tree:      []treeEntry{},
		})
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.listAccessFilesAtRef(
		context.Background(),
		"commit-sha",
	)
	if err == nil {
		t.Fatal("expected pagination error")
	}

	if !strings.Contains(err.Error(), "pagination did not advance") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestForgejoAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"message":"Forbidden"}`)
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.latestCommitSHA(context.Background())
	if err == nil {
		t.Fatal("expected API error")
	}

	if !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAccessFilePath(t *testing.T) {
	invalid := []string{
		"",
		"alice.yaml",
		"/access/alice.yaml",
		"../access/alice.yaml",
		"access/../inventory.yaml",
		"access\\alice.yaml",
		"access//alice.yaml",
	}

	for _, filePath := range invalid {
		t.Run(strings.ReplaceAll(filePath, "/", "_"), func(t *testing.T) {
			if err := validateAccessFilePath(filePath); err == nil {
				t.Fatalf("expected error for %q", filePath)
			}
		})
	}
}
