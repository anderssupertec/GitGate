package forgejo

import (
	"context"
	"encoding/base64"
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
		case "/api/v1/repos/group/project/commits":
			if r.URL.Query().Get("sha") != "main" {
				t.Errorf("commit sha = %q, want main", r.URL.Query().Get("sha"))
			}
			_, _ = fmt.Fprintf(w, `[{"sha":%q}]`, expectedSHA)

		case "/api/v1/repos/group/project/contents/inventory.yaml":
			refs["inventory"] = r.URL.Query().Get("ref")
			_, _ = fmt.Fprintf(w,
				`{"type":"file","encoding":"base64","content":%q}`,
				base64.StdEncoding.EncodeToString([]byte("servers: {}\n")),
			)

		case "/api/v1/repos/group/project/git/trees/" + expectedSHA:
			if r.URL.Query().Get("recursive") != "true" {
				t.Errorf("recursive = %q, want true", r.URL.Query().Get("recursive"))
			}
			refs["tree"] = expectedSHA
			_, _ = fmt.Fprint(w, `{
				"truncated": false,
				"tree": [
					{"path":"access/alice.yaml","type":"blob"}
				]
			}`)

		case "/api/v1/repos/group/project/contents/access/alice.yaml":
			refs["events"] = r.URL.Query().Get("ref")
			_, _ = fmt.Fprintf(w,
				`{"type":"file","encoding":"base64","content":%q}`,
				base64.StdEncoding.EncodeToString([]byte("events: []\n")),
			)

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewHTTPClient(
		server.URL+"/group/project",
		"main",
		"test-token",
		server.Client(),
	)
	if err != nil {
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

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
