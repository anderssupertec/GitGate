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

const (
	bootstrapTestServerID = "550e8400-e29b-41d4-a716-446655440000"
	bootstrapTestName     = "gitgate-test"
)

type bootstrapTestRepository struct {
	files      map[string][]byte
	writeCount int
	commitID   string
}

func newBootstrapTestRepository() *bootstrapTestRepository {
	return &bootstrapTestRepository{
		files:    make(map[string][]byte),
		commitID: "test-commit-id",
	}
}

func (repository *bootstrapTestRepository) handler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Header.Get("PRIVATE-TOKEN") != "test-token" {
		http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}

	const prefix = "/api/v4/projects/group/subgroup/project"

	switch {
	case r.Method == http.MethodGet && r.URL.Path == prefix+"/":
		_, _ = fmt.Fprint(w, `{
			"archived": false,
			"permissions": {
				"project_access": {"access_level": 30}
			}
		}`)
		return

	case r.Method == http.MethodGet &&
		r.URL.Path == prefix+"/repository/commits":
		_, _ = fmt.Fprintf(
			w,
			`[{"id":%q}]`,
			repository.commitID,
		)
		return

	case r.Method == http.MethodGet &&
		r.URL.Path == prefix+"/repository/tree":
		repository.handleTree(w, r)
		return

	case strings.HasPrefix(
		r.URL.Path,
		prefix+"/repository/files/",
	):
		filePath := strings.TrimPrefix(
			r.URL.Path,
			prefix+"/repository/files/",
		)

		switch r.Method {
		case http.MethodGet:
			repository.handleGet(w, filePath)
		case http.MethodPost:
			repository.handleWrite(w, r, filePath, false)
		case http.MethodPut:
			repository.handleWrite(w, r, filePath, true)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return

	default:
		http.NotFound(w, r)
	}
}

func (repository *bootstrapTestRepository) handleTree(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.URL.Query().Get("path") != "" {
		http.Error(w, `{"message":"Unexpected tree path"}`, http.StatusBadRequest)
		return
	}

	type entry struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}

	entries := make([]entry, 0, len(repository.files))
	for filePath := range repository.files {
		if strings.Contains(filePath, "/") {
			continue
		}

		entries = append(entries, entry{
			Name: filePath,
			Path: filePath,
			Type: "blob",
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(entries)
}

func (repository *bootstrapTestRepository) handleGet(
	w http.ResponseWriter,
	filePath string,
) {
	content, exists := repository.files[filePath]
	if !exists {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		return
	}

	_ = json.NewEncoder(w).Encode(fileResponse{
		FilePath: filePath,
		Encoding: "base64",
		Content:  base64.StdEncoding.EncodeToString(content),
	})
}

func (repository *bootstrapTestRepository) handleWrite(
	w http.ResponseWriter,
	r *http.Request,
	filePath string,
	update bool,
) {
	var request bootstrapFileRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, `{"message":"Invalid JSON"}`, http.StatusBadRequest)
		return
	}

	if request.Branch != "main" {
		http.Error(w, `{"message":"Invalid branch"}`, http.StatusBadRequest)
		return
	}
	if request.CommitMessage == "" {
		http.Error(w, `{"message":"Missing commit message"}`, http.StatusBadRequest)
		return
	}

	_, exists := repository.files[filePath]
	if update && !exists {
		http.Error(w, `{"message":"File not found"}`, http.StatusNotFound)
		return
	}
	if !update && exists {
		http.Error(w, `{"message":"File already exists"}`, http.StatusBadRequest)
		return
	}
	if update && request.LastCommitID != repository.commitID {
		http.Error(w, `{"message":"Invalid last_commit_id"}`, http.StatusBadRequest)
		return
	}

	repository.files[filePath] = []byte(request.Content)
	repository.writeCount++
	repository.commitID = fmt.Sprintf("test-commit-%d", repository.writeCount)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprint(w, `{}`)
}

func newBootstrapTestClient(
	t *testing.T,
	repository *bootstrapTestRepository,
) (*HTTPClient, func()) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(repository.handler))

	client := newTestClient(server)
	client.branch = "main"

	return client, server.Close
}

func TestBootstrapControlRepositoryInitializesEmptyRepository(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err != nil {
		t.Fatalf("BootstrapControlRepository() error = %v", err)
	}

	inventory := string(repository.files[initialInventoryPath])
	if !strings.Contains(inventory, bootstrapTestName) {
		t.Fatalf("inventory does not contain server name:\n%s", inventory)
	}
	if !strings.Contains(inventory, bootstrapTestServerID) {
		t.Fatalf("inventory does not contain server ID:\n%s", inventory)
	}
	if !strings.Contains(inventory, "status: active") {
		t.Fatalf("inventory does not contain active status:\n%s", inventory)
	}

	access := string(repository.files[initialAccessPath])
	if !strings.Contains(access, "events: []") {
		t.Fatalf("unexpected initial access file:\n%s", access)
	}

	if repository.writeCount != 2 {
		t.Errorf("write count = %d, want 2", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryIsIdempotent(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	for i := 0; i < 2; i++ {
		if err := client.BootstrapControlRepository(
			context.Background(),
			bootstrapTestName,
			bootstrapTestServerID,
		); err != nil {
			t.Fatalf("bootstrap attempt %d: %v", i+1, err)
		}
	}

	if repository.writeCount != 2 {
		t.Errorf(
			"write count after repeated bootstrap = %d, want 2",
			repository.writeCount,
		)
	}
}

func TestBootstrapControlRepositoryRegistersServerInExistingInventory(
	t *testing.T,
) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte("servers: {}\n")

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	); err != nil {
		t.Fatalf("BootstrapControlRepository() error = %v", err)
	}

	inventory := string(repository.files[initialInventoryPath])
	if !strings.Contains(inventory, bootstrapTestName) {
		t.Fatalf("inventory does not contain server name:\n%s", inventory)
	}
	if !strings.Contains(inventory, bootstrapTestServerID) {
		t.Fatalf("inventory does not contain server ID:\n%s", inventory)
	}
	if repository.writeCount != 2 {
		t.Errorf("write count = %d, want 2", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryRejectsNameConflict(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte(
		"servers:\n" +
			"  " + bootstrapTestName + ":\n" +
			"    id: \"550e8400-e29b-41d4-a716-446655440001\"\n" +
			"    status: active\n" +
			"    tags: []\n",
	)

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil {
		t.Fatal("expected server name conflict")
	}
	if !strings.Contains(err.Error(), "different ID") {
		t.Fatalf("unexpected error: %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryRejectsIDConflict(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte(
		"servers:\n" +
			"  another-server:\n" +
			"    id: \"" + bootstrapTestServerID + "\"\n" +
			"    status: active\n" +
			"    tags: []\n",
	)

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil {
		t.Fatal("expected server ID conflict")
	}
	if !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("unexpected error: %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryDoesNotOverwriteExistingRepository(
	t *testing.T,
) {
	repository := newBootstrapTestRepository()
	repository.files["README.md"] = []byte("# Existing repository\n")

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil {
		t.Fatal("expected error for non-empty repository")
	}
	if !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("unexpected error: %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
	if string(repository.files["README.md"]) != "# Existing repository\n" {
		t.Fatal("existing README was modified")
	}
}

func TestBootstrapControlRepositoryPreservesExistingAccessFile(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte("servers: {}\n")

	existingAccess := []byte("events:\n  - id: existing-event\n")
	repository.files[initialAccessPath] = existingAccess

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	); err != nil {
		t.Fatalf("BootstrapControlRepository() error = %v", err)
	}

	if string(repository.files[initialAccessPath]) != string(existingAccess) {
		t.Fatal("existing access file was modified")
	}
}

func TestBootstrapControlRepositoryRejectsInvalidServerID(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		"not-a-uuid",
	)
	if err == nil {
		t.Fatal("expected invalid UUID error")
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestFindRegisteredServerID(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte(
		"servers:\n" +
			"  " + bootstrapTestName + ":\n" +
			"    id: \"" + bootstrapTestServerID + "\"\n" +
			"    status: active\n" +
			"    tags: []\n",
	)

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	id, found, err := client.FindRegisteredServerID(
		context.Background(),
		bootstrapTestName,
	)
	if err != nil {
		t.Fatalf("FindRegisteredServerID() error = %v", err)
	}
	if !found {
		t.Fatal("expected registered server")
	}
	if id != bootstrapTestServerID {
		t.Fatalf("server ID = %q, want %q", id, bootstrapTestServerID)
	}
}

func TestValidateWriteAccess(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.ValidateWriteAccess(context.Background()); err != nil {
		t.Fatalf("ValidateWriteAccess() error = %v", err)
	}
}

func TestValidateReadAccess(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.ValidateReadAccess(context.Background()); err != nil {
		t.Fatalf("ValidateReadAccess() error = %v", err)
	}
}
