package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestListAccessFilesFiltersAndSortsEntries(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/test-owner/test-repo/contents/access" {
			t.Errorf("request path = %q, want access directory endpoint", r.URL.Path)
		}

		if r.Method != http.MethodGet {
			t.Errorf("request method = %q, want GET", r.Method)
		}

		_, _ = fmt.Fprint(w, `[
			{"name":"bob.yaml","path":"access/bob.yaml","type":"file"},
			{"name":"notes.txt","path":"access/notes.txt","type":"file"},
			{"name":"alice.YAML","path":"access/alice.YAML","type":"file"},
			{"name":"archive.yaml","path":"access/archive.yaml","type":"dir"},
			{"name":"readme.md","path":"access/readme.md","type":"file"}
		]`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	files, err := client.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}

	want := []string{
		"access/alice.YAML",
		"access/bob.yaml",
	}

	if len(files) != len(want) {
		t.Fatalf("ListAccessFiles() returned %v, want %v", files, want)
	}

	for i := range want {
		if files[i] != want[i] {
			t.Errorf("files[%d] = %q, want %q", i, files[i], want[i])
		}
	}
}

func TestListAccessFilesReturnsEmptyDirectory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	files, err := client.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}

	if len(files) != 0 {
		t.Fatalf("ListAccessFiles() returned %v, want no files", files)
	}
}

func TestListAccessFilesRejectsUnexpectedPaths(t *testing.T) {
	tests := []struct {
		name  string
		entry string
	}{
		{
			name:  "path outside access directory",
			entry: `{"name":"alice.yaml","path":"other/alice.yaml","type":"file"}`,
		},
		{
			name:  "parent directory traversal",
			entry: `{"name":"../alice.yaml","path":"access/../alice.yaml","type":"file"}`,
		},
		{
			name:  "nested path",
			entry: `{"name":"nested/alice.yaml","path":"access/nested/alice.yaml","type":"file"}`,
		},
		{
			name:  "backslash path",
			entry: `{"name":"..\\alice.yaml","path":"access/..\\alice.yaml","type":"file"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `[%s]`, tt.entry)
			}))
			defer server.Close()

			client := newTestHTTPClient(server)

			_, err := client.ListAccessFiles(context.Background())
			if err == nil {
				t.Fatal("ListAccessFiles() error = nil, want path validation error")
			}
		})
	}
}

func TestListAccessFilesRejectsInvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[{"name":`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err == nil {
		t.Fatal("expected JSON decoding error")
	}

	if !strings.Contains(err.Error(), "decode GitHub access directory") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestListAccessFilesRejectsNullResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `null`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err == nil {
		t.Fatal("expected error for null directory response")
	}
}

func TestListAccessFilesReturnsAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, `{"message":"Not Found"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err == nil {
		t.Fatal("expected GitHub API error")
	}

	if !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(err.Error(), "Not Found") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestListAccessFilesRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `[%s]`, strings.Repeat(" ", maxResponseSize))
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err == nil {
		t.Fatal("expected oversized response error")
	}

	if !strings.Contains(err.Error(), "exceeds the size limit") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestListAccessFilesRequestCanBeCancelled(t *testing.T) {
	entered := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		_, err := client.ListAccessFiles(ctx)
		done <- err
	}()

	select {
	case <-entered:
	case <-done:
		t.Fatal("request returned before reaching the server")
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP request did not reach the server")
	}

	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("directory request did not stop after cancellation")
	}
}

func TestListAccessFilesSendsExpectedHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", r.Method)
		}

		if r.URL.Path != "/repos/test-owner/test-repo/contents/access" {
			t.Errorf("path = %q", r.URL.Path)
		}

		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("unexpected Authorization header")
		}

		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Error("unexpected Accept header")
		}

		if r.Header.Get("User-Agent") != githubUserAgent {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}

		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf(
				"unexpected API version: %q",
				r.Header.Get("X-GitHub-Api-Version"),
			)
		}

		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}
}

func TestListAccessFilesRejectsJSONObjectResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"name":"alice.yaml","path":"access/alice.yaml","type":"file"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.ListAccessFiles(context.Background())
	if err == nil {
		t.Fatal("expected error for JSON object response")
	}
}

func TestListAccessFilesRejectsInvalidFileNames(t *testing.T) {
	tests := []struct {
		name  string
		entry string
	}{
		{
			name:  "missing name",
			entry: `{"path":"access/alice.yaml","type":"file"}`,
		},
		{
			name:  "missing path",
			entry: `{"name":"alice.yaml","type":"file"}`,
		},
		{
			name:  "empty name",
			entry: `{"name":"","path":"access/","type":"file"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, `[%s]`, tt.entry)
			}))
			defer server.Close()

			client := newTestHTTPClient(server)

			_, err := client.ListAccessFiles(context.Background())
			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
