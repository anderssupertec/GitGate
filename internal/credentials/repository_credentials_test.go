//go:build !windows

package credentials

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepositoryRuntimeTokenGitLab(t *testing.T) {
	const token = "glpat_test_token"

	dir := t.TempDir()
	previousPath := repositoryTokenFilePath
	repositoryTokenFilePath = func(provider string) string {
		return filepath.Join(dir, provider+".token")
	}
	t.Cleanup(func() {
		repositoryTokenFilePath = previousPath
	})

	t.Setenv("GITGATE_GITLAB_TOKEN", "temporary")
	if err := os.Unsetenv("GITGATE_GITLAB_TOKEN"); err != nil {
		t.Fatal(err)
	}

	if err := WriteRepositoryRuntimeToken("gitlab", token); err != nil {
		t.Fatalf("WriteRepositoryRuntimeToken() error = %v", err)
	}

	got, err := ReadRepositoryRuntimeToken("gitlab")
	if err != nil {
		t.Fatalf("ReadRepositoryRuntimeToken() error = %v", err)
	}
	if got != token {
		t.Fatalf("token = %q, want %q", got, token)
	}

	info, err := os.Stat(repositoryTokenFilePath("gitlab"))
	if err != nil {
		t.Fatalf("stat credential file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("credential file permissions = %04o, want 0600", got)
	}
}

func TestRepositoryRuntimeTokenUsesProviderEnvironmentVariable(t *testing.T) {
	const token = "glpat_environment_token"

	dir := t.TempDir()
	previousPath := repositoryTokenFilePath
	repositoryTokenFilePath = func(provider string) string {
		return filepath.Join(dir, provider+".token")
	}
	t.Cleanup(func() {
		repositoryTokenFilePath = previousPath
	})

	t.Setenv("GITGATE_GITLAB_TOKEN", token)

	got, err := ReadRepositoryRuntimeToken("gitlab")
	if err != nil {
		t.Fatalf("ReadRepositoryRuntimeToken() error = %v", err)
	}
	if got != token {
		t.Fatalf("token = %q, want %q", got, token)
	}
}

func TestRepositoryRuntimeTokenRejectsUnsupportedProvider(t *testing.T) {
	if _, err := ReadRepositoryRuntimeToken("unknown"); err == nil {
		t.Fatal("expected unsupported provider error")
	}

	if err := WriteRepositoryRuntimeToken("unknown", "token"); err == nil {
		t.Fatal("expected unsupported provider error")
	}
}

func TestRepositoryRuntimeTokenRejectsInvalidToken(t *testing.T) {
	if err := WriteRepositoryRuntimeToken("gitlab", " "); err == nil {
		t.Fatal("expected empty token error")
	}

	if err := WriteRepositoryRuntimeToken("gitlab", "token\x00invalid"); err == nil {
		t.Fatal("expected invalid character error")
	}
}
