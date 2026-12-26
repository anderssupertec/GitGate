package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSnapshotUsesSameCommitForAllRequests(t *testing.T) {
	const expectedSHA = "0123456789abcdef0123456789abcdef01234567"

	requestedPaths := make(map[string]string)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %q, want GET", r.Method)
		}

		switch r.URL.Path {
		case "/repos/test-owner/test-repo/commits":
			if got := r.URL.Query().Get("per_page"); got != "1" {
				t.Errorf("per_page = %q, want 1", got)
			}

			_ = json.NewEncoder(w).Encode([]commitResponse{
				{SHA: expectedSHA},
			})

		case "/repos/test-owner/test-repo/contents/inventory.yaml":
			requestedPaths["inventory"] = r.URL.Query().Get("ref")

			_ = json.NewEncoder(w).Encode(contentsResponse{
				Type:     "file",
				Encoding: "base64",
				Content: base64.StdEncoding.EncodeToString(
					[]byte("servers: {}\n"),
				),
			})

		case "/repos/test-owner/test-repo/contents/access":
			requestedPaths["directory"] = r.URL.Query().Get("ref")

			_, _ = fmt.Fprint(w, `[
				{"name":"alice.yaml","path":"access/alice.yaml","type":"file"}
			]`)

		case "/repos/test-owner/test-repo/contents/access/alice.yaml":
			requestedPaths["events"] = r.URL.Query().Get("ref")

			eventFile := "events: []\n"

			_ = json.NewEncoder(w).Encode(contentsResponse{
				Type:     "file",
				Encoding: "base64",
				Content:  base64.StdEncoding.EncodeToString([]byte(eventFile)),
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	snapshot, err := client.BeginSnapshot(context.Background())
	if err != nil {
		t.Fatalf("BeginSnapshot() error = %v", err)
	}

	if got := snapshot.CommitSHA(); got != expectedSHA {
		t.Fatalf("CommitSHA() = %q, want %q", got, expectedSHA)
	}

	if _, err := snapshot.LoadServers(context.Background()); err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}

	files, err := snapshot.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}

	if len(files) != 1 || files[0] != "access/alice.yaml" {
		t.Fatalf("ListAccessFiles() = %v, want [access/alice.yaml]", files)
	}

	if _, err := snapshot.LoadAccessEvents(
		context.Background(),
		"access/alice.yaml",
	); err != nil {
		t.Fatalf("LoadAccessEvents() error = %v", err)
	}

	for name, got := range requestedPaths {
		if got != expectedSHA {
			t.Errorf("%s ref = %q, want %q", name, got, expectedSHA)
		}
	}

	if len(requestedPaths) != 3 {
		t.Fatalf("number of Contents API requests = %d, want 3", len(requestedPaths))
	}
}

func TestBeginSnapshotRejectsEmptyCommitList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.BeginSnapshot(context.Background())
	if err == nil {
		t.Fatal("BeginSnapshot() error = nil, want error")
	}
}

func TestBeginSnapshotRejectsMissingSHA(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[{}]`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.BeginSnapshot(context.Background())
	if err == nil {
		t.Fatal("BeginSnapshot() error = nil, want error")
	}
}

func TestBeginSnapshotHandlesGitHubAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"message":"Forbidden"}`)
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	_, err := client.BeginSnapshot(context.Background())
	if err == nil {
		t.Fatal("BeginSnapshot() error = nil, want error")
	}
}
