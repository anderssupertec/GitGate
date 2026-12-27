package health

import (
	"os"
	"testing"
)

func TestProcessExistsCurrentProcess(t *testing.T) {
	exists, err := ProcessExists(os.Getpid())
	if err != nil {
		t.Fatalf("ProcessExists() error = %v", err)
	}

	if !exists {
		t.Fatal("ProcessExists() = false, want true for current process")
	}
}

func TestProcessExistsRejectsInvalidPID(t *testing.T) {
	tests := []struct {
		name string
		pid  int
	}{
		{
			name: "zero PID",
			pid:  0,
		},
		{
			name: "negative PID",
			pid:  -1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exists, err := ProcessExists(tt.pid)

			if err == nil {
				t.Fatal("ProcessExists() error = nil, want error")
			}

			if exists {
				t.Fatal("ProcessExists() = true, want false")
			}
		})
	}
}

func TestProcessExistsNonexistentPID(t *testing.T) {
	const nonexistentPID = 2147483647

	exists, err := ProcessExists(nonexistentPID)
	if err != nil {
		t.Fatalf("ProcessExists() error = %v", err)
	}

	if exists {
		t.Fatal("ProcessExists() = true, want false")
	}
}
