//go:build !windows

package credentials

import (
	"os"
	"path/filepath"
	"testing"
)

func useTemporaryCredentialFile(t *testing.T) string {
	t.Helper()

	previousPath := githubTokenFilePath
	githubTokenFilePath = filepath.Join(t.TempDir(), "gitgate", "github.token")

	t.Cleanup(func() {
		githubTokenFilePath = previousPath
	})

	return githubTokenFilePath
}

func unsetGitHubTokenEnvironment(t *testing.T) {
	t.Helper()

	t.Setenv(GitHubTokenEnvironmentVariable, "temporary_test_value")

	if err := os.Unsetenv(GitHubTokenEnvironmentVariable); err != nil {
		t.Fatal(err)
	}
}

func TestReadGitHubToken(t *testing.T) {
	const token = "github_pat_test_token"

	t.Run("missing", func(t *testing.T) {
		useTemporaryCredentialFile(t)
		unsetGitHubTokenEnvironment(t)

		if _, err := ReadGitHubToken(); err == nil {
			t.Fatal("expected error when environment variable and credential file are missing")
		}
	})

	t.Run("environment variable", func(t *testing.T) {
		useTemporaryCredentialFile(t)
		t.Setenv(GitHubTokenEnvironmentVariable, token)

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("trims environment whitespace", func(t *testing.T) {
		useTemporaryCredentialFile(t)
		t.Setenv(GitHubTokenEnvironmentVariable, " \n"+token+"\t ")

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("reads credential file", func(t *testing.T) {
		path := useTemporaryCredentialFile(t)
		unsetGitHubTokenEnvironment(t)

		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(token), 0600); err != nil {
			t.Fatal(err)
		}

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("rejects insecure credential file permissions", func(t *testing.T) {
		path := useTemporaryCredentialFile(t)
		unsetGitHubTokenEnvironment(t)

		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte(token), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := ReadGitHubToken(); err == nil {
			t.Fatal("expected insecure permissions error")
		}
	})

	t.Run("environment takes precedence over file", func(t *testing.T) {
		path := useTemporaryCredentialFile(t)
		t.Setenv(GitHubTokenEnvironmentVariable, token)

		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte("file_token"), 0600); err != nil {
			t.Fatal(err)
		}

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want environment token %q", got, token)
		}
	})
}

func TestWriteGitHubToken(t *testing.T) {
	const token = "github_pat_test_token"

	t.Run("writes protected credential file", func(t *testing.T) {
		path := useTemporaryCredentialFile(t)
		unsetGitHubTokenEnvironment(t)

		if err := WriteGitHubToken(token); err != nil {
			t.Fatalf("WriteGitHubToken() error = %v", err)
		}

		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat credential file: %v", err)
		}

		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("credential file permissions = %04o, want 0600", got)
		}

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("replaces existing credential", func(t *testing.T) {
		path := useTemporaryCredentialFile(t)
		unsetGitHubTokenEnvironment(t)

		if err := WriteGitHubToken("old_token"); err != nil {
			t.Fatal(err)
		}

		if err := WriteGitHubToken(token); err != nil {
			t.Fatalf("WriteGitHubToken() error = %v", err)
		}

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}

		if _, err := os.Stat(path); err != nil {
			t.Fatalf("credential file does not exist: %v", err)
		}
	})

	t.Run("rejects empty token", func(t *testing.T) {
		useTemporaryCredentialFile(t)

		if err := WriteGitHubToken(" \t\n"); err == nil {
			t.Fatal("expected empty token error")
		}
	})

	t.Run("rejects NUL character", func(t *testing.T) {
		useTemporaryCredentialFile(t)

		if err := WriteGitHubToken("token\x00invalid"); err == nil {
			t.Fatal("expected invalid character error")
		}
	})
}
