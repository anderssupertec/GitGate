package main

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateHeartbeatDirectoryIsolation(t *testing.T) {
	root := t.TempDir()

	stateDirectory := filepath.Join(root, "state")
	heartbeatDirectory := filepath.Join(root, "heartbeat")

	tests := []struct {
		name               string
		stateDirectory     string
		heartbeatDirectory string
		wantError          bool
	}{
		{
			name:               "same directory",
			stateDirectory:     stateDirectory,
			heartbeatDirectory: stateDirectory,
			wantError:          true,
		},
		{
			name:               "heartbeat directory is parent",
			stateDirectory:     filepath.Join(root, "state", "nested"),
			heartbeatDirectory: stateDirectory,
			wantError:          true,
		},
		{
			name:               "heartbeat directory is direct child",
			stateDirectory:     stateDirectory,
			heartbeatDirectory: filepath.Join(stateDirectory, "health"),
			wantError:          false,
		},
		{
			name:               "sibling directories",
			stateDirectory:     stateDirectory,
			heartbeatDirectory: heartbeatDirectory,
			wantError:          false,
		},
		{
			name:               "similar prefix is not an ancestor",
			stateDirectory:     filepath.Join(root, "state-data"),
			heartbeatDirectory: stateDirectory,
			wantError:          false,
		},
		{
			name:               "heartbeat directory is deeper descendant",
			stateDirectory:     stateDirectory,
			heartbeatDirectory: filepath.Join(stateDirectory, "health", "heartbeat"),
			wantError:          false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateHeartbeatDirectoryIsolation(
				test.stateDirectory,
				test.heartbeatDirectory,
			)

			if test.wantError && err == nil {
				t.Fatal("expected an error, got nil")
			}

			if !test.wantError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateHeartbeatDirectoryIsolationRejectsRelativePaths(
	t *testing.T,
) {
	err := validateHeartbeatDirectoryIsolation(
		"state",
		"heartbeat",
	)
	if err == nil {
		t.Fatal("expected an error for relative paths")
	}
}

func TestValidateHeartbeatDirectoryIsolationCaseInsensitive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("case-insensitive path comparison is Windows-specific")
	}

	root := t.TempDir()
	stateDirectory := filepath.Join(root, "State")
	heartbeatDirectory := filepath.Join(root, "state")

	err := validateHeartbeatDirectoryIsolation(
		stateDirectory,
		heartbeatDirectory,
	)
	if err == nil {
		t.Fatal("expected an error for paths differing only by case")
	}
}
