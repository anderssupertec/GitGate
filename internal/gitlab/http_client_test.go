package gitlab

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
		projectID: "group/subgroup/project",
		branch:    "main",
		token:     "test-token",
		apiURL:    server.URL + "/api/v4",
		client:    server.Client(),
	}
}

func TestNewHTTPClient(t *testing.T) {
	client, err := NewHTTPClient(
		"https://gitlab.example.com/group/subgroup/project.git",
		"main",
		"test-token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.projectID != "group/subgroup/project" {
		t.Fatalf("projectID = %q", client.projectID)
	}

	if client.branch != "main" {
		t.Fatalf("branch = %q", client.branch)
	}

	if client.apiURL != "https://gitlab.example.com/api/v4" {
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
		{"missing namespace", "https://gitlab.example.com", "main", "token"},
		{"missing project", "https://gitlab.example.com/group", "main", "token"},
		{"missing branch", "https://gitlab.example.com/group/project", "", "token"},
		{"missing token", "https://gitlab.example.com/group/project", "main", ""},
		{"URL credentials", "https://user:pass@gitlab.example.com/group/project", "main", "token"},
		{"URL query", "https://gitlab.example.com/group/project?x=1", "main", "token"},
		{"unsupported scheme", "ssh://gitlab.example.com/group/project", "main", "token"},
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

func TestGitLabRequestUsesPrivateToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Header.Get("PRIVATE-TOKEN") != "test-token" {
			t.Errorf("unexpected PRIVATE-TOKEN header")
		}

		if r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Authorization header")
		}

		if r.Header.Get("User-Agent") != gitLabUserAgent {
			t.Errorf("unexpected User-Agent")
		}

		_, _ = fmt.Fprint(w, `[{"id":"0123456789abcdef"}]`)
	}))
	defer server.Close()

	client := newTestClient(server)

	sha, err := client.latestCommitSHA(context.Background())
	if err != nil {
		t.Fatalf("latestCommitSHA() error = %v", err)
	}

	if sha != "0123456789abcdef" {
		t.Fatalf("SHA = %q", sha)
	}
}

func TestLatestCommitUsesBranch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Path != "/api/v4/projects/group/subgroup/project/repository/commits" {
			t.Errorf("path = %q", r.URL.Path)
		}

		if r.URL.Query().Get("ref_name") != "main" {
			t.Errorf("ref_name = %q", r.URL.Query().Get("ref_name"))
		}

		if r.URL.Query().Get("per_page") != "1" {
			t.Errorf("per_page = %q", r.URL.Query().Get("per_page"))
		}

		_, _ = fmt.Fprint(w, `[{"id":"commit-sha"}]`)
	}))
	defer server.Close()

	client := newTestClient(server)

	_, err := client.latestCommitSHA(context.Background())
	if err != nil {
		t.Fatalf("latestCommitSHA() error = %v", err)
	}
}

func TestLoadFileAtRef(t *testing.T) {
	const content = "servers: {}\n"

	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if !strings.Contains(r.URL.EscapedPath(), "repository%2Ffiles%2Finventory.yaml") &&
			r.URL.Path != "/api/v4/projects/group/subgroup/project/repository/files/inventory.yaml" {
			t.Errorf("unexpected path: %s", r.URL.EscapedPath())
		}

		if r.URL.Query().Get("ref") != "commit-sha" {
			t.Errorf("ref = %q", r.URL.Query().Get("ref"))
		}

		_ = json.NewEncoder(w).Encode(fileResponse{
			FilePath: "inventory.yaml",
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

func TestListAccessFilesPagination(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Query().Get("path") != "access" {
			t.Errorf("path query = %q", r.URL.Query().Get("path"))
		}

		if r.URL.Query().Get("ref") != "commit-sha" {
			t.Errorf("ref = %q", r.URL.Query().Get("ref"))
		}

		switch r.URL.Query().Get("page") {
		case "1":
			w.Header().Set("X-Next-Page", "2")
			_, _ = fmt.Fprint(w, `[
				{"name":"bob.yaml","path":"access/bob.yaml","type":"blob"},
				{"name":"notes.txt","path":"access/notes.txt","type":"blob"}
			]`)
		case "2":
			_, _ = fmt.Fprint(w, `[
				{"name":"alice.yaml","path":"access/alice.yaml","type":"blob"}
			]`)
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

	if len(files) != 2 {
		t.Fatalf("files = %v", files)
	}

	if files[0] != "access/alice.yaml" ||
		files[1] != "access/bob.yaml" {
		t.Fatalf("files = %v", files)
	}
}

func TestGitLabAPIError(t *testing.T) {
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
