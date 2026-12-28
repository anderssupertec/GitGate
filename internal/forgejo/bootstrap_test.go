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

const (
	bootstrapTestServerID = "550e8400-e29b-41d4-a716-446655440000"
	bootstrapTestName     = "gitgate-test"
)

type bootstrapTestRepository struct {
	files      map[string][]byte
	fileSHAs   map[string]string
	writeCount int
	commitID   string
}

func newBootstrapTestRepository() *bootstrapTestRepository {
	return &bootstrapTestRepository{
		files:    make(map[string][]byte),
		fileSHAs: make(map[string]string),
	}
}

func (repository *bootstrapTestRepository) handler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Header.Get("Authorization") != "token test-token" {
		http.Error(w, `{"message":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}

	const prefix = "/api/v1/repos/test-owner/test-repo"

	switch {
	case r.Method == http.MethodGet &&
		(r.URL.Path == prefix || r.URL.Path == prefix+"/"):
		repository.handleRepository(w)

	case r.Method == http.MethodGet &&
		r.URL.Path == prefix+"/commits":
		repository.handleCommits(w)

	case strings.HasPrefix(r.URL.Path, prefix+"/contents/"):
		filePath := strings.TrimPrefix(
			r.URL.Path,
			prefix+"/contents/",
		)

		switch r.Method {
		case http.MethodGet:
			repository.handleGet(w, filePath)
		case http.MethodPut:
			repository.handleWrite(w, r, filePath)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	default:
		http.NotFound(w, r)
	}
}

func (repository *bootstrapTestRepository) handleRepository(
	w http.ResponseWriter,
) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"archived": false,
		"empty":    len(repository.files) == 0,
		"permissions": map[string]bool{
			"push":  true,
			"admin": false,
		},
	})
}

func (repository *bootstrapTestRepository) handleCommits(
	w http.ResponseWriter,
) {
	if repository.commitID == "" {
		_, _ = fmt.Fprint(w, `[]`)
		return
	}

	_ = json.NewEncoder(w).Encode([]commitResponse{
		{SHA: repository.commitID},
	})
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

	_ = json.NewEncoder(w).Encode(bootstrapFileResponse{
		Type:     "file",
		Encoding: "base64",
		Content:  base64.StdEncoding.EncodeToString(content),
		SHA:      repository.fileSHAs[filePath],
	})
}

func (repository *bootstrapTestRepository) handleWrite(
	w http.ResponseWriter,
	r *http.Request,
	filePath string,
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
	if request.Message == "" {
		http.Error(w, `{"message":"Missing commit message"}`, http.StatusBadRequest)
		return
	}

	_, exists := repository.files[filePath]
	if exists && request.SHA == "" {
		http.Error(w, `{"message":"File already exists"}`, http.StatusBadRequest)
		return
	}
	if !exists && request.SHA != "" {
		http.Error(w, `{"message":"File not found"}`, http.StatusNotFound)
		return
	}
	if exists && request.SHA != repository.fileSHAs[filePath] {
		http.Error(w, `{"message":"Invalid file SHA"}`, http.StatusBadRequest)
		return
	}

	content, err := base64.StdEncoding.DecodeString(request.Content)
	if err != nil {
		http.Error(w, `{"message":"Invalid file content"}`, http.StatusBadRequest)
		return
	}

	repository.writeCount++
	repository.files[filePath] = content
	repository.fileSHAs[filePath] = fmt.Sprintf(
		"file-sha-%d",
		repository.writeCount,
	)
	repository.commitID = fmt.Sprintf(
		"commit-sha-%d",
		repository.writeCount,
	)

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
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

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
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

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
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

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
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

	existingAccess := []byte("events:\n  - id: existing-event\n")
	repository.files[initialAccessPath] = existingAccess
	repository.fileSHAs[initialAccessPath] = "access-sha"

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
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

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

func TestFindRegisteredServerIDReturnsNotFound(t *testing.T) {
	repository := newBootstrapTestRepository()
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	_, found, err := client.FindRegisteredServerID(
		context.Background(),
		bootstrapTestName,
	)
	if err != nil {
		t.Fatalf("FindRegisteredServerID() error = %v", err)
	}
	if found {
		t.Fatal("expected server not to be found")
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
	repository.commitID = "test-commit"
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.ValidateReadAccess(context.Background()); err != nil {
		t.Fatalf("ValidateReadAccess() error = %v", err)
	}
}

func TestValidateWriteAccessRejectsArchivedRepository(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_, _ = fmt.Fprint(w, `{
			"archived": true,
			"empty": false,
			"permissions": {"push": true}
		}`)
	}))
	defer server.Close()

	client := newTestClient(server)

	err := client.ValidateWriteAccess(context.Background())
	if err == nil || !strings.Contains(err.Error(), "archived") {
		t.Fatalf("expected archived repository error, got %v", err)
	}
}

func TestValidateWriteAccessRejectsMissingPushPermission(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_, _ = fmt.Fprint(w, `{
			"archived": false,
			"empty": false,
			"permissions": {"push": false, "admin": false}
		}`)
	}))
	defer server.Close()

	client := newTestClient(server)

	err := client.ValidateWriteAccess(context.Background())
	if err == nil || !strings.Contains(err.Error(), "push permission") {
		t.Fatalf("expected insufficient permission error, got %v", err)
	}
}

func TestBootstrapControlRepositoryRejectsInvalidInventory(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte("invalid: [yaml")
	repository.fileSHAs[initialInventoryPath] = "inventory-sha"

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil {
		t.Fatal("expected invalid inventory error")
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}
