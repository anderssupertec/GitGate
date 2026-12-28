package bitbucket

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSnapshotUsesSameCommitForAllReads(t *testing.T) {
	const expectedSHA = "0123456789abcdef0123456789abcdef01234567"

	refs := make(map[string]string)

	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		switch r.URL.Path {
		case "/2.0/repositories/group/project/commits/main":
			if r.URL.Query().Get("pagelen") != "1" {
				t.Errorf("pagelen = %q, want 1", r.URL.Query().Get("pagelen"))
			}
			_, _ = fmt.Fprintf(w,
				`{"values":[{"hash":%q}]}`,
				expectedSHA,
			)

		case "/2.0/repositories/group/project/src/" + expectedSHA + "/inventory.yaml":
			refs["inventory"] = expectedSHA
			_, _ = fmt.Fprint(w, "servers: {}\n")

		case "/2.0/repositories/group/project/src/" + expectedSHA + "/access":
			refs["tree"] = expectedSHA
			_, _ = fmt.Fprint(w, `{
				"values": [
					{"type":"commit_file","path":"access/alice.yaml"},
					{"type":"commit_directory","path":"access/nested"},
					{"type":"commit_file","path":"access/notes.txt"}
				]
			}`)

		case "/2.0/repositories/group/project/src/" + expectedSHA + "/access/alice.yaml":
			refs["events"] = expectedSHA
			_, _ = fmt.Fprint(w, "events: []\n")

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewHTTPClient(
		"https://bitbucket.org/group/project",
		"main",
		"test-token",
		server.Client(),
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}
	client.apiURL = server.URL + "/2.0"

	snapshot, err := client.BeginSnapshot(context.Background())
	if err != nil {
		t.Fatalf("BeginSnapshot() error = %v", err)
	}

	if snapshot.CommitSHA() != expectedSHA {
		t.Fatalf(
			"CommitSHA() = %q, want %q",
			snapshot.CommitSHA(),
			expectedSHA,
		)
	}

	if _, err := snapshot.LoadServers(context.Background()); err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}

	files, err := snapshot.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}

	if len(files) != 1 || files[0] != "access/alice.yaml" {
		t.Fatalf("files = %v, want [access/alice.yaml]", files)
	}

	if _, err := snapshot.LoadAccessEvents(
		context.Background(),
		"access/alice.yaml",
	); err != nil {
		t.Fatalf("LoadAccessEvents() error = %v", err)
	}

	for name, ref := range refs {
		if ref != expectedSHA {
			t.Errorf("%s ref = %q, want %q", name, ref, expectedSHA)
		}
	}

	if len(refs) != 3 {
		t.Fatalf("read operations = %d, want 3", len(refs))
	}
}

func TestSnapshotRejectsInvalidAccessFilePath(t *testing.T) {
	s := &snapshot{
		client: &HTTPClient{},
		sha:    "test",
	}

	invalidPaths := []string{
		"",
		"inventory.yaml",
		"/access/alice.yaml",
		"access/../inventory.yaml",
		"access\\alice.yaml",
	}

	for _, filePath := range invalidPaths {
		t.Run(filePath, func(t *testing.T) {
			_, err := s.LoadAccessEvents(context.Background(), filePath)
			if err == nil {
				t.Fatalf(
					"LoadAccessEvents(%q) expected an error",
					filePath,
				)
			}
		})
	}
}