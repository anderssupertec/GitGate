package gitlab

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
		case "/api/v4/projects/group/subgroup/project/repository/commits":
			_, _ = fmt.Fprintf(w, `[{"id":%q}]`, expectedSHA)

		case "/api/v4/projects/group/subgroup/project/repository/files/inventory.yaml":
			refs["inventory"] = r.URL.Query().Get("ref")
			_, _ = fmt.Fprintf(w,
				`{"file_path":"inventory.yaml","encoding":"base64","content":%q}`,
				base64.StdEncoding.EncodeToString([]byte("servers: {}\n")),
			)

		case "/api/v4/projects/group/subgroup/project/repository/tree":
			refs["tree"] = r.URL.Query().Get("ref")
			_, _ = fmt.Fprint(w, `[
				{"name":"alice.yaml","path":"access/alice.yaml","type":"blob"}
			]`)

		case "/api/v4/projects/group/subgroup/project/repository/files/access%2Falice.yaml",
			"/api/v4/projects/group/subgroup/project/repository/files/access/alice.yaml":
			refs["events"] = r.URL.Query().Get("ref")
			eventFile := "events: []\n"
			_, _ = fmt.Fprintf(w,
				`{"file_path":"access/alice.yaml","encoding":"base64","content":%q}`,
				base64.StdEncoding.EncodeToString([]byte(eventFile)),
			)

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := newTestClient(server)

	snapshot, err := client.BeginSnapshot(context.Background())
	if err != nil {
		t.Fatalf("BeginSnapshot() error = %v", err)
	}

	if snapshot.CommitSHA() != expectedSHA {
		t.Fatalf("CommitSHA() = %q", snapshot.CommitSHA())
	}

	if _, err := snapshot.LoadServers(context.Background()); err != nil {
		t.Fatalf("LoadServers() error = %v", err)
	}

	files, err := snapshot.ListAccessFiles(context.Background())
	if err != nil {
		t.Fatalf("ListAccessFiles() error = %v", err)
	}

	if len(files) != 1 || files[0] != "access/alice.yaml" {
		t.Fatalf("files = %v", files)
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
