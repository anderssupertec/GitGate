package github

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
	files       map[string][]byte
	shas        map[string]string
	nextSHA     int
	putRequests int
}

func newBootstrapTestRepository() *bootstrapTestRepository {
	return &bootstrapTestRepository{
		files:   make(map[string][]byte),
		shas:    make(map[string]string),
		nextSHA: 1,
	}
}

func (repository *bootstrapTestRepository) handler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method == http.MethodGet && r.URL.Query().Get("ref") != "main" {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		return
	}

	const contentsPrefix = "/repos/test-owner/test-repo/contents"

	if r.URL.Path != contentsPrefix &&
		!strings.HasPrefix(r.URL.Path, contentsPrefix+"/") {
		http.NotFound(w, r)
		return
	}

	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}

	filePath := strings.TrimPrefix(r.URL.Path, contentsPrefix)
	filePath = strings.TrimPrefix(filePath, "/")

	if filePath == "" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		repository.handleRoot(w)
		return
	}

	switch r.Method {
	case http.MethodGet:
		repository.handleGet(w, filePath)
	case http.MethodPut:
		repository.handlePut(w, r, filePath)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (repository *bootstrapTestRepository) handleRoot(w http.ResponseWriter) {
	if len(repository.files) == 0 {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		return
	}

	type entry struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}

	entries := make([]entry, 0, len(repository.files))
	for path := range repository.files {
		if strings.Contains(path, "/") {
			continue
		}

		entries = append(entries, entry{
			Name: path,
			Path: path,
			Type: "file",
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

	response := map[string]string{
		"type":     "file",
		"encoding": "base64",
		"content":  base64.StdEncoding.EncodeToString(content),
		"sha":      repository.shas[filePath],
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (repository *bootstrapTestRepository) handlePut(
	w http.ResponseWriter,
	r *http.Request,
	filePath string,
) {
	repository.putRequests++

	var request bootstrapFileRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, `{"message":"Invalid JSON"}`, http.StatusBadRequest)
		return
	}

	if request.Branch != "main" {
		http.Error(w, `{"message":"Invalid branch"}`, http.StatusUnprocessableEntity)
		return
	}

	if request.Message == "" {
		http.Error(w, `{"message":"Missing commit message"}`, http.StatusBadRequest)
		return
	}

	_, exists := repository.files[filePath]

	if exists {
		if request.SHA == "" || request.SHA != repository.shas[filePath] {
			http.Error(w, `{"message":"SHA mismatch"}`, http.StatusConflict)
			return
		}
	} else if request.SHA != "" {
		http.Error(w, `{"message":"Unexpected SHA"}`, http.StatusConflict)
		return
	}

	content, err := base64.StdEncoding.DecodeString(request.Content)
	if err != nil {
		http.Error(w, `{"message":"Invalid content"}`, http.StatusBadRequest)
		return
	}

	repository.files[filePath] = content
	repository.shas[filePath] = fmt.Sprintf("test-sha-%d", repository.nextSHA)
	repository.nextSHA++

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	_ = json.NewEncoder(w).Encode(map[string]any{
		"content": map[string]string{
			"path": filePath,
			"sha":  repository.shas[filePath],
		},
	})
}

func newBootstrapTestClient(
	t *testing.T,
	repository *bootstrapTestRepository,
) (*HTTPClient, func()) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(repository.handler))

	client := newTestHTTPClient(server)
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

	if repository.putRequests != 2 {
		t.Errorf("PUT requests = %d, want 2", repository.putRequests)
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

	if repository.putRequests != 2 {
		t.Errorf(
			"PUT requests after repeated bootstrap = %d, want 2",
			repository.putRequests,
		)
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
	repository.shas[initialInventoryPath] = "existing-sha"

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

	if repository.putRequests != 0 {
		t.Errorf("unexpected PUT requests: %d", repository.putRequests)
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
	repository.shas[initialInventoryPath] = "existing-sha"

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

	if repository.putRequests != 0 {
		t.Errorf("unexpected PUT requests: %d", repository.putRequests)
	}
}

func TestBootstrapControlRepositoryDoesNotOverwriteExistingRepository(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files["README.md"] = []byte("# Existing repository\n")
	repository.shas["README.md"] = "readme-sha"

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil {
		t.Fatal("expected error for non-empty repository without inventory")
	}

	if !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("unexpected error: %v", err)
	}

	if repository.putRequests != 0 {
		t.Errorf("unexpected PUT requests: %d", repository.putRequests)
	}

	if string(repository.files["README.md"]) != "# Existing repository\n" {
		t.Fatal("existing README was modified")
	}
}

func TestBootstrapControlRepositoryPreservesExistingAccessFile(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.files[initialInventoryPath] = []byte(
		"servers: {}\n",
	)
	repository.shas[initialInventoryPath] = "inventory-sha"

	existingAccess := []byte("events:\n  - id: existing-event\n")
	repository.files[initialAccessPath] = existingAccess
	repository.shas[initialAccessPath] = "access-sha"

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

	if repository.putRequests != 0 {
		t.Errorf("unexpected PUT requests: %d", repository.putRequests)
	}
}
