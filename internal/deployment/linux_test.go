//go:build linux

package deployment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallExecutable(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	destination := filepath.Join(dir, "bin", "gitgate")

	content := []byte("test executable content")
	if err := os.WriteFile(source, content, 0600); err != nil {
		t.Fatal(err)
	}

	if err := installExecutable(source, destination); err != nil {
		t.Fatalf("installExecutable() error = %v", err)
	}

	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("installed content = %q, want %q", got, content)
	}

	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("installed permissions = %04o, want 0755", info.Mode().Perm())
	}
}

func TestInstallExecutableFailurePreservesDestination(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "gitgate")

	original := []byte("existing executable")
	if err := os.WriteFile(destination, original, 0755); err != nil {
		t.Fatal(err)
	}

	err := installExecutable(filepath.Join(dir, "missing"), destination)
	if err == nil {
		t.Fatal("installExecutable() expected an error")
	}

	got, readErr := os.ReadFile(destination)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != string(original) {
		t.Fatalf("destination changed after failure: %q", got)
	}
}

func TestInstallUnit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "systemd", "gitgate.service")
	content := "[Unit]\nDescription=GitGate test\n"

	if err := installUnit(path, content); err != nil {
		t.Fatalf("installUnit() error = %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("unit content = %q, want %q", got, content)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("unit permissions = %04o, want 0644", info.Mode().Perm())
	}
}

func TestInstallUnitReplacesPreviousContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gitgate.service")

	if err := os.WriteFile(path, []byte("old unit"), 0644); err != nil {
		t.Fatal(err)
	}

	const updated = "[Unit]\nDescription=Updated GitGate\n"
	if err := installUnit(path, updated); err != nil {
		t.Fatalf("installUnit() error = %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != updated {
		t.Fatalf("unit content = %q, want %q", got, updated)
	}
}

func TestSystemdUnits(t *testing.T) {
	tests := []struct {
		name    string
		content string
		checks  []string
	}{
		{
			name:    "main",
			content: mainUnit,
			checks: []string{
				"ExecStart=" + BinaryPath + " service --config " + ConfigPath,
				"Restart=on-failure",
				"User=root",
			},
		},
		{
			name:    "health",
			content: healthUnit,
			checks: []string{
				"ExecStart=" + BinaryPath + " health-service --config " + ConfigPath,
				"Restart=on-failure",
				"User=root",
				"gitgate.service",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, expected := range tt.checks {
				if !strings.Contains(tt.content, expected) {
					t.Errorf("unit does not contain %q", expected)
				}
			}
		})
	}
}
