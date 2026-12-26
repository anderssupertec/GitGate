package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestHTTPClient(server *httptest.Server) *HTTPClient {
	return &HTTPClient{
		owner:      "test-owner",
		repository: "test-repo",
		token:      "test-token",
		httpClient: server.Client(),
		baseURL:    server.URL,
	}
}

func TestNewHTTPClient(t *testing.T) {
	client, err := NewHTTPClient("test-owner/test-repo", "test-token", nil)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.owner != "test-owner" {
		t.Fatalf("owner = %q, want test-owner", client.owner)
	}
	if client.repository != "test-repo" {
		t.Fatalf("repository = %q, want test-repo", client.repository)
	}
	if client.token != "test-token" {
		t.Fatal("token was not stored")
	}
	if client.httpClient == nil {
		t.Fatal("HTTP client was not initialized")
	}
}

func TestNewHTTPClientTrimsInput(t *testing.T) {
	client, err := NewHTTPClient(" test-owner/test-repo ", " test-token ", nil)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	if client.owner != "test-owner" {
		t.Fatalf("owner = %q, want test-owner", client.owner)
	}
	if client.repository != "test-repo" {
		t.Fatalf("repository = %q, want test-repo", client.repository)
	}
	if client.token != "test-token" {
		t.Fatalf("token = %q, want trimmed token", client.token)
	}
}

func TestNewHTTPClientRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name       string
		repository string
		token      string
	}{
		{
			name:       "missing repository",
			repository: "",
			token:      "token",
		},
		{
			name:       "invalid repository format",
			repository: "owner/repo/extra",
			token:      "token",
		},
		{
			name:       "missing owner",
			repository: "/repo",
			token:      "token",
		},
		{
			name:       "missing repository name",
			repository: "owner/",
			token:      "token",
		},
		{
			name:       "missing token",
			repository: "owner/repo",
			token:      " ",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewHTTPClient(test.repository, test.token, nil)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestHTTPClientLoadServers(t *testing.T) {
	inventory := `servers:
  server-01:
    id: "550e8400-e29b-41d4-a716-446655440001"
    status: active
    tags:
      - production
      - web
  server-02:
    id: "550e8400-e29b-41d4-a716-446655440002"
    status: disabled
    tags:
      - database
`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", r.Method)
		}
		if r.URL.Path != "/repos/test-owner/test-repo/contents/inventory.yaml" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected Authorization header")
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("unexpected Accept header")
		}
		if r.Header.Get("User-Agent") != githubUserAgent {
			t.Errorf("User-Agent = %q, want %q", r.Header.Get("User-Agent"), githubUserAgent)
		}
		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf(
				"X-GitHub-Api-Version = %q, want 2022-11-28",
				r.Header.Get("X-GitHub-Api-Version"),
			)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(contentsResponse{
			Type:     "file",
			Encoding: "base64",
			Content:  base64.StdEncoding.EncodeToString([]byte(inventory)),
		})
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	servers, err := client.LoadServers(context.Background())
	if err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}

	if len(servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(servers))
	}

	if servers[0].Name != "server-01" ||
		servers[0].ID != "550e8400-e29b-41d4-a716-446655440001" ||
		servers[0].Status != "active" {
		t.Errorf("unexpected first server: %+v", servers[0])
	}

	if servers[1].Name != "server-02" ||
		servers[1].ID != "550e8400-e29b-41d4-a716-446655440002" ||
		servers[1].Status != "disabled" {
		t.Errorf("unexpected second server: %+v", servers[1])
	}

	if len(servers[0].Tags) != 2 ||
		servers[0].Tags[0] != "production" ||
		servers[0].Tags[1] != "web" {
		t.Errorf("unexpected first server tags: %v", servers[0].Tags)
	}
}

func TestHTTPClientLoadAccessEvents(t *testing.T) {
	eventFile := `events:
  - id: "000001"
    targets:
      servers:
        - server-01
      tags:
        - production
    access:
      source_ip: "203.0.113.10"
      protocol: tcp
      ports:
        - 22
        - 443
      duration: 30m
`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/test-owner/test-repo/contents/access/alice.yaml" {
			t.Errorf("path = %q", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(contentsResponse{
			Type:     "file",
			Encoding: "base64",
			Content:  base64.StdEncoding.EncodeToString([]byte(eventFile)),
		})
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	events, err := client.LoadAccessEvents(context.Background(), "access/alice.yaml")
	if err != nil {
		t.Fatalf("LoadAccessEvents() error = %v", err)
	}

	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}

	event := events[0]

	if event.ID != "000001" {
		t.Errorf("event ID = %q, want 000001", event.ID)
	}
	if event.Protocol != "tcp" {
		t.Errorf("protocol = %q, want tcp", event.Protocol)
	}
	if len(event.Ports) != 2 || event.Ports[0] != 22 || event.Ports[1] != 443 {
		t.Errorf("unexpected ports: %v", event.Ports)
	}
}

func TestHTTPClientRejectsInvalidAccessFilePath(t *testing.T) {
	client := &HTTPClient{}

	invalidPaths := []string{
		"",
		"alice.yaml",
		"/access/alice.yaml",
		"../access/alice.yaml",
		"access/../inventory.yaml",
		"access\\alice.yaml",
		"access//alice.yaml",
	}

	for _, filePath := range invalidPaths {
		t.Run(strings.ReplaceAll(filePath, "/", "_"), func(t *testing.T) {
			_, err := client.LoadAccessEvents(context.Background(), filePath)
			if err == nil {
				t.Fatalf("expected an error for path %q", filePath)
			}
		})
	}
}

func TestHTTPClientHandlesGitHubAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.LoadServers(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}

	if !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("unexpected error: %v", err)
	}
}
