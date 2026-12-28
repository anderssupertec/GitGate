package main

import (
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/config"
)

func TestValidateRepositoryProvider(t *testing.T) {
	tests := []struct {
		provider string
		wantErr  string
	}{
		{
			provider: config.RepositoryProviderGitHub,
		},
		{
			provider: config.RepositoryProviderGitLab,
			wantErr:  "not implemented yet",
		},
		{
			provider: config.RepositoryProviderGitea,
			wantErr:  "not implemented yet",
		},
		{
			provider: config.RepositoryProviderForgejo,
			wantErr:  "not implemented yet",
		},
		{
			provider: config.RepositoryProviderBitbucket,
			wantErr:  "not implemented yet",
		},
		{
			provider: "unknown",
			wantErr:  "unsupported repository provider",
		},
	}

	for _, test := range tests {
		t.Run(test.provider, func(t *testing.T) {
			err := validateRepositoryProvider(test.provider)

			if test.wantErr == "" {
				if err != nil {
					t.Fatalf("validateRepositoryProvider() error = %v", err)
				}
				return
			}

			if err == nil {
				t.Fatal("validateRepositoryProvider() error = nil")
			}

			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf(
					"error = %q, want it to contain %q",
					err,
					test.wantErr,
				)
			}
		})
	}
}
