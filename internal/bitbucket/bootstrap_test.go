package bitbucket

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
)

const (
	bootstrapTestServerID = "550e8400-e29b-41d4-a716-446655440000"
	bootstrapTestName     = "gitgate-test"
	bootstrapTestRepoUUID = "{85d67b4e-571d-44e9-a507-fa476935aa98}"
)

type bootstrapTestRepository struct {
	files      map[string][]byte
	writeCount int
	commitID   string
	empty      bool
}

func newBootstrapTestRepository() *bootstrapTestRepository {
	return &bootstrapTestRepository{
		files:    make(map[string][]byte),
		commitID: "test-commit",
		empty:    true,
	}
}

func (repository *bootstrapTestRepository) handler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, `{"error":{"message":"Unauthorized"}}`, http.StatusUnauthorized)
		return
	}

	const prefix = "/2.0/repositories/group/project"

	switch {
	case r.Method == http.MethodGet && r.URL.Path == prefix:
		repository.handleRepository(w)

	case r.Method == http.MethodGet &&
		r.URL.Path == "/2.0/user/workspaces/group/permissions/repositories":
		repository.handlePermissions(w, r)

	case r.Method == http.MethodGet &&
		r.URL.Path == prefix+"/commits/main":
		repository.handleCommits(w)

	case r.Method == http.MethodGet &&
		strings.HasPrefix(r.URL.Path, prefix+"/src/"):
		filePath := strings.TrimPrefix(r.URL.Path, prefix+"/src/")
		repository.handleGet(w, filePath)

	case r.Method == http.MethodPost && r.URL.Path == prefix+"/src":
		repository.handleWrite(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (repository *bootstrapTestRepository) handleRepository(
	w http.ResponseWriter,
) {
	response := map[string]any{
		"uuid": bootstrapTestRepoUUID,
	}
	if !repository.empty {
		response["mainbranch"] = map[string]string{"name": "main"}
	} else {
		response["mainbranch"] = nil
	}
	writeJSON(w, response)
}

func (repository *bootstrapTestRepository) handlePermissions(
	w http.ResponseWriter,
	r *http.Request,
) {
	if !strings.Contains(r.URL.Query().Get("q"), bootstrapTestRepoUUID) {
		http.Error(w, `{"error":{"message":"Invalid query"}}`, http.StatusBadRequest)
		return
	}

	writeJSON(w, map[string]any{
		"values": []any{
			map[string]any{
				"permission": "write",
				"repository": map[string]string{
					"uuid": bootstrapTestRepoUUID,
				},
			},
		},
	})
}

func (repository *bootstrapTestRepository) handleCommits(
	w http.ResponseWriter,
) {
	if repository.commitID == "" {
		writeJSON(w, map[string]any{"values": []any{}})
		return
	}
	writeJSON(w, map[string]any{
		"values": []any{
			map[string]string{"hash": repository.commitID},
		},
	})
}

func (repository *bootstrapTestRepository) handleGet(
	w http.ResponseWriter,
	pathValue string,
) {
	parts := strings.SplitN(pathValue, "/", 2)
	if len(parts) != 2 {
		http.NotFound(w, nil)
		return
	}

	filePath, err := url.PathUnescape(parts[1])
	if err != nil {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}

	content, exists := repository.files[filePath]
	if !exists {
		http.Error(
			w,
			`{"error":{"message":"Not Found"}}`,
			http.StatusNotFound,
		)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(content)
}

func (repository *bootstrapTestRepository) handleWrite(
	w http.ResponseWriter,
	r *http.Request,
) {
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		http.Error(w, "invalid multipart form", http.StatusBadRequest)
		return
	}

	if r.FormValue("branch") != "main" {
		http.Error(w, "invalid branch", http.StatusBadRequest)
		return
	}
	if r.FormValue("message") == "" {
		http.Error(w, "missing commit message", http.StatusBadRequest)
		return
	}

	if len(r.MultipartForm.File) != 1 {
		http.Error(w, "expected one uploaded file", http.StatusBadRequest)
		return
	}

	var filePath string
	var fileHeader *multipart.FileHeader

	for fieldName, files := range r.MultipartForm.File {
		if len(files) != 1 {
			http.Error(w, "expected one file per path", http.StatusBadRequest)
			return
		}
		filePath = fieldName
		fileHeader = files[0]
	}

	if filePath != initialInventoryPath && filePath != initialAccessPath {
		http.Error(w, "unexpected repository path", http.StatusBadRequest)
		return
	}
	if fileHeader.Filename != path.Base(filePath) {
		http.Error(w, "unexpected uploaded filename", http.StatusBadRequest)
		return
	}

	file, err := fileHeader.Open()
	if err != nil {
		http.Error(w, "cannot open uploaded file", http.StatusBadRequest)
		return
	}
	defer file.Close()

	content, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "cannot read uploaded file", http.StatusBadRequest)
		return
	}

	repository.files[filePath] = content
	repository.writeCount++
	repository.empty = false
	repository.commitID = fmt.Sprintf("test-commit-%d", repository.writeCount)
	w.WriteHeader(http.StatusCreated)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func newBootstrapTestClient(
	t *testing.T,
	repository *bootstrapTestRepository,
) (*HTTPClient, func()) {
	t.Helper()

	server := httptest.NewTLSServer(http.HandlerFunc(repository.handler))

	client, err := NewHTTPClient(
		"https://bitbucket.org/group/project",
		"main",
		"test-token",
		server.Client(),
	)
	if err != nil {
		server.Close()
		t.Fatalf("NewHTTPClient() error = %v", err)
	}

	client.apiURL = server.URL + "/2.0"
	return client, server.Close
}

func TestBootstrapControlRepositoryInitializesEmptyRepository(t *testing.T) {
	repository := newBootstrapTestRepository()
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
	if !strings.Contains(inventory, "status: active") {
		t.Fatalf("inventory does not contain active status:\n%s", inventory)
	}

	if !strings.Contains(
		string(repository.files[initialAccessPath]),
		"events: []",
	) {
		t.Fatal("initial access file was not created")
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
		t.Errorf("write count = %d, want 2", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryRegistersExistingInventory(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.empty = false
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
	if !strings.Contains(inventory, bootstrapTestName) ||
		!strings.Contains(inventory, bootstrapTestServerID) {
		t.Fatalf("server was not registered:\n%s", inventory)
	}
}

func TestBootstrapControlRepositoryRejectsNameConflict(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.empty = false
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
	if err == nil || !strings.Contains(err.Error(), "different ID") {
		t.Fatalf("expected name conflict, got %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryRejectsIDConflict(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.empty = false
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
	if err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("expected ID conflict, got %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryRejectsNonEmptyRepository(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.empty = false
	repository.files["README.md"] = []byte("# Existing repository\n")

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	)
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("expected non-empty repository error, got %v", err)
	}
	if repository.writeCount != 0 {
		t.Errorf("unexpected writes: %d", repository.writeCount)
	}
}

func TestBootstrapControlRepositoryPreservesAccessFile(t *testing.T) {
	repository := newBootstrapTestRepository()
	repository.empty = false
	repository.files[initialInventoryPath] = []byte("servers: {}\n")
	repository.files[initialAccessPath] = []byte(
		"events:\n  - id: existing-event\n",
	)

	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.BootstrapControlRepository(
		context.Background(),
		bootstrapTestName,
		bootstrapTestServerID,
	); err != nil {
		t.Fatalf("BootstrapControlRepository() error = %v", err)
	}

	if !strings.Contains(
		string(repository.files[initialAccessPath]),
		"existing-event",
	) {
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
	repository.empty = false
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
	if !found || id != bootstrapTestServerID {
		t.Fatalf("got id=%q found=%v", id, found)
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
	client, cleanup := newBootstrapTestClient(t, repository)
	defer cleanup()

	if err := client.ValidateReadAccess(context.Background()); err != nil {
		t.Fatalf("ValidateReadAccess() error = %v", err)
	}
}

func TestValidateWriteAccessRejectsReadOnlyPermission(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch r.URL.Path {
		case "/2.0/repositories/group/project":
			writeJSON(w, map[string]string{"uuid": bootstrapTestRepoUUID})

		case "/2.0/user/workspaces/group/permissions/repositories":
			writeJSON(w, map[string]any{
				"values": []any{
					map[string]any{
						"permission": "read",
						"repository": map[string]string{
							"uuid": bootstrapTestRepoUUID,
						},
					},
				},
			})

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
		t.Fatal(err)
	}
	client.apiURL = server.URL + "/2.0"

	if err := client.ValidateWriteAccess(context.Background()); err == nil {
		t.Fatal("expected read-only permission to be rejected")
	}
}

func TestWriteBootstrapFileUsesMultipartRepositoryPath(t *testing.T) {
	var receivedFilePath string
	var receivedFileName string
	var receivedContent string
	var receivedMessage string
	var receivedBranch string

	server := httptest.NewTLSServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %q, want POST", r.Method)
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data;") {
			t.Errorf("unexpected Content-Type: %q", r.Header.Get("Content-Type"))
		}

		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("ParseMultipartForm() error = %v", err)
			http.Error(w, "invalid multipart form", http.StatusBadRequest)
			return
		}

		receivedMessage = r.FormValue("message")
		receivedBranch = r.FormValue("branch")

		if len(r.MultipartForm.File) != 1 {
			t.Errorf("uploaded file fields = %d, want 1", len(r.MultipartForm.File))
			http.Error(w, "missing file", http.StatusBadRequest)
			return
		}

		for fieldName, files := range r.MultipartForm.File {
			if len(files) != 1 {
				t.Errorf("files for %q = %d, want 1", fieldName, len(files))
				http.Error(w, "invalid file count", http.StatusBadRequest)
				return
			}

			receivedFilePath = fieldName
			receivedFileName = files[0].Filename

			file, err := files[0].Open()
			if err != nil {
				t.Errorf("Open() error = %v", err)
				return
			}
			defer file.Close()

			content, err := io.ReadAll(file)
			if err != nil {
				t.Errorf("ReadAll() error = %v", err)
				return
			}
			receivedContent = string(content)
		}

		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	client, err := NewHTTPClient(
		"https://bitbucket.org/group/project",
		"main",
		"test-token",
		server.Client(),
	)
	if err != nil {
		t.Fatal(err)
	}
	client.apiURL = server.URL + "/2.0"

	if err := client.writeBootstrapFile(
		context.Background(),
		"access/initial.yaml",
		[]byte("events: []\n"),
		"Initialize access events",
	); err != nil {
		t.Fatalf("writeBootstrapFile() error = %v", err)
	}

	if receivedFilePath != "access/initial.yaml" {
		t.Errorf("multipart field name = %q, want access/initial.yaml", receivedFilePath)
	}
	if receivedFileName != "initial.yaml" {
		t.Errorf("filename = %q, want initial.yaml", receivedFileName)
	}
	if receivedContent != "events: []\n" {
		t.Errorf("content = %q", receivedContent)
	}
	if receivedMessage != "Initialize access events" {
		t.Errorf("message = %q", receivedMessage)
	}
	if receivedBranch != "main" {
		t.Errorf("branch = %q, want main", receivedBranch)
	}
}
