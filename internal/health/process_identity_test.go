package health

import (
	"testing"
)

func TestProcessIdentityCurrentProcess(t *testing.T) {
	identity, err := ProcessIdentity(currentProcessID())
	if err != nil {
		t.Fatalf("ProcessIdentity() error = %v", err)
	}

	if identity == "" {
		t.Fatal("ProcessIdentity() returned an empty identity")
	}
}

func TestProcessIdentityIsStable(t *testing.T) {
	pid := currentProcessID()

	first, err := ProcessIdentity(pid)
	if err != nil {
		t.Fatalf("first ProcessIdentity() error = %v", err)
	}

	second, err := ProcessIdentity(pid)
	if err != nil {
		t.Fatalf("second ProcessIdentity() error = %v", err)
	}

	if first != second {
		t.Errorf(
			"ProcessIdentity() changed: first=%q second=%q",
			first,
			second,
		)
	}
}

func TestProcessIdentityRejectsInvalidPID(t *testing.T) {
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
			identity, err := ProcessIdentity(tt.pid)

			if err == nil {
				t.Fatal("ProcessIdentity() error = nil, want error")
			}

			if identity != "" {
				t.Errorf(
					"ProcessIdentity() = %q, want empty string",
					identity,
				)
			}
		})
	}
}

func TestProcessIdentityNonexistentPID(t *testing.T) {
	const nonexistentPID = 2147483647

	identity, err := ProcessIdentity(nonexistentPID)
	if err == nil {
		t.Fatal("ProcessIdentity() error = nil, want error")
	}

	if identity != "" {
		t.Errorf(
			"ProcessIdentity() = %q, want empty string",
			identity,
		)
	}
}
