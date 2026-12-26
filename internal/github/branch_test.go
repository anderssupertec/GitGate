package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewHTTPClientForBranch(t *testing.T) {
	client, err := NewHTTPClientForBranch(
		"test-owner/test-repo",
		"  development  ",
		"test-token",
		nil,
	)
	if err != nil {
		t.Fatalf("NewHTTPClientForBranch() error = %v", err)
	}

	if client.branch != "development" {
		t.Errorf("branch = %q, want development", client.branch)
	}
}

func TestNewHTTPClientForBranchRejectsEmptyBranch(t *testing.T) {
	_, err := NewHTTPClientForBranch(
		"test-owner/test-repo",
		"  ",
		"test-token",
		nil,
	)
	if err == nil {
		t.Fatal("NewHTTPClientForBranch() error = nil, want error")
	}
}

func TestBeginSnapshotUsesConfiguredBranch(t *testing.T) {
	const (
		expectedBranch = "development"
		expectedSHA    = "0123456789abcdef0123456789abcdef01234567"
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/test-owner/test-repo/commits" {
			t.Errorf("request path = %q", r.URL.Path)
		}

		if got := r.URL.Query().Get("per_page"); got != "1" {
			t.Errorf("per_page = %q, want 1", got)
		}

		if got := r.URL.Query().Get("sha"); got != expectedBranch {
			t.Errorf("sha = %q, want %q", got, expectedBranch)
		}

		_ = json.NewEncoder(w).Encode([]commitResponse{
			{SHA: expectedSHA},
		})
	}))
	defer server.Close()

	client, err := NewHTTPClientForBranch(
		"test-owner/test-repo",
		expectedBranch,
		"test-token",
		server.Client(),
	)
	if err != nil {
		t.Fatalf("NewHTTPClientForBranch() error = %v", err)
	}

	client.baseURL = server.URL

	snapshot, err := client.BeginSnapshot(context.Background())
	if err != nil {
		t.Fatalf("BeginSnapshot() error = %v", err)
	}

	if got := snapshot.CommitSHA(); got != expectedSHA {
		t.Errorf("CommitSHA() = %q, want %q", got, expectedSHA)
	}
}

func TestBeginSnapshotUsesDefaultBranchWhenUnconfigured(t *testing.T) {
	const expectedSHA = "0123456789abcdef0123456789abcdef01234567"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("sha"); got != "" {
			t.Errorf("sha = %q, want empty for default branch", got)
		}

		_ = json.NewEncoder(w).Encode([]commitResponse{
			{SHA: expectedSHA},
		})
	}))
	defer server.Close()

	client := newTestHTTPClient(server)

	snapshot, err := client.BeginSnapshot(context.Background())
	if err != nil {
		t.Fatalf("BeginSnapshot() error = %v", err)
	}

	if got := snapshot.CommitSHA(); got != expectedSHA {
		t.Errorf("CommitSHA() = %q, want %q", got, expectedSHA)
	}
}

func TestBeginSnapshotReportsConfiguredBranchWithoutCommits(t *testing.T) {
	const expectedBranch = "development"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[]`)
	}))
	defer server.Close()

	client, err := NewHTTPClientForBranch(
		"test-owner/test-repo",
		expectedBranch,
		"test-token",
		server.Client(),
	)
	if err != nil {
		t.Fatalf("NewHTTPClientForBranch() error = %v", err)
	}

	client.baseURL = server.URL

	_, err = client.BeginSnapshot(context.Background())
	if err == nil {
		t.Fatal("BeginSnapshot() error = nil, want error")
	}

	if got := err.Error(); got != `GitHub branch "development" has no commits` {
		t.Errorf("error = %q", got)
	}
}
