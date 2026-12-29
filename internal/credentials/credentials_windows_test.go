//go:build windows

package credentials

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepositoryRuntimeTokenDPAPI(t *testing.T) {
	const token = "github_pat_windows_test_token"

	directory := t.TempDir()

	previousPath := repositoryCredentialFilePath
	repositoryCredentialFilePath = func(provider string) string {
		return filepath.Join(directory, provider+".dpapi")
	}
	t.Cleanup(func() {
		repositoryCredentialFilePath = previousPath
	})

	if err := WriteRepositoryRuntimeToken("github", token); err != nil {
		t.Fatalf("WriteRepositoryRuntimeToken() error = %v", err)
	}

	path := repositoryCredentialFilePath("github")

	encrypted, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read encrypted credential: %v", err)
	}

	if len(encrypted) == 0 {
		t.Fatal("encrypted credential is empty")
	}

	if string(encrypted) == token {
		t.Fatal("credential was stored without encryption")
	}

	got, err := ReadRepositoryRuntimeToken("github")
	if err != nil {
		t.Fatalf("ReadRepositoryRuntimeToken() error = %v", err)
	}

	if got != token {
		t.Fatalf("credential = %q, want %q", got, token)
	}
}

func TestRepositoryRuntimeTokenDPAPIRejectsInvalidProvider(t *testing.T) {
	if err := WriteRepositoryRuntimeToken("unknown", "token"); err == nil {
		t.Fatal("expected unsupported provider error")
	}

	if _, err := ReadRepositoryRuntimeToken("unknown"); err == nil {
		t.Fatal("expected unsupported provider error")
	}
}

func TestRepositoryRuntimeTokenDPAPIRejectsInvalidToken(t *testing.T) {
	if err := WriteRepositoryRuntimeToken("github", " "); err == nil {
		t.Fatal("expected empty token error")
	}

	if err := WriteRepositoryRuntimeToken("github", "token\x00invalid"); err == nil {
		t.Fatal("expected NUL character error")
	}
}

func TestRepositoryRuntimeTokenDPAPIMissingCredential(t *testing.T) {
	directory := t.TempDir()

	previousPath := repositoryCredentialFilePath
	repositoryCredentialFilePath = func(provider string) string {
		return filepath.Join(directory, provider+".dpapi")
	}
	t.Cleanup(func() {
		repositoryCredentialFilePath = previousPath
	})

	if _, err := ReadRepositoryRuntimeToken("github"); err == nil {
		t.Fatal("expected missing credential error")
	}
}
