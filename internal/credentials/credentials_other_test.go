//go:build !windows

package credentials

import (
	"strings"
	"testing"
)

func TestReadGitHubToken(t *testing.T) {
	const token = "github_pat_test_token"

	t.Run("missing", func(t *testing.T) {
		t.Setenv(GitHubTokenEnvironmentVariable, "")

		if _, err := ReadGitHubToken(); err == nil {
			t.Fatal("expected error for empty token")
		}
	})

	t.Run("valid", func(t *testing.T) {
		t.Setenv(GitHubTokenEnvironmentVariable, token)

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("trims whitespace", func(t *testing.T) {
		t.Setenv(GitHubTokenEnvironmentVariable, " \n"+token+"\t ")

		got, err := ReadGitHubToken()
		if err != nil {
			t.Fatalf("ReadGitHubToken() error = %v", err)
		}

		if got != token {
			t.Fatalf("ReadGitHubToken() = %q, want %q", got, token)
		}
	})

	t.Run("rejects whitespace only", func(t *testing.T) {
		t.Setenv(GitHubTokenEnvironmentVariable, " \t\n")

		if _, err := ReadGitHubToken(); err == nil {
			t.Fatal("expected error for whitespace-only token")
		}
	})

	t.Run("rejects null byte", func(t *testing.T) {
		t.Setenv(GitHubTokenEnvironmentVariable, token+"\x00")

		_, err := ReadGitHubToken()
		if err == nil {
			t.Fatal("expected error for token containing null byte")
		}

		if !strings.Contains(err.Error(), "invalid character") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
