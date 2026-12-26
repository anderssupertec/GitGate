package access

import (
	"errors"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestCheckDuplicateAcceptsIdenticalEvent(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	fingerprint := [32]byte{1, 2, 3}

	existing := []domain.Grant{
		{
			Identity:    identity,
			Fingerprint: fingerprint,
		},
	}

	duplicate, err := CheckDuplicate(existing, identity, fingerprint)
	if err != nil {
		t.Fatalf("CheckDuplicate() error = %v", err)
	}

	if !duplicate {
		t.Fatal("expected event to be identified as duplicate")
	}
}

func TestCheckDuplicateRejectsChangedEvent(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	existing := []domain.Grant{
		{
			Identity:    identity,
			Fingerprint: [32]byte{1, 2, 3},
		},
	}

	duplicate, err := CheckDuplicate(
		existing,
		identity,
		[32]byte{4, 5, 6},
	)

	if !errors.Is(err, ErrEventIntegrityViolation) {
		t.Fatalf("error = %v, want ErrEventIntegrityViolation", err)
	}

	if duplicate {
		t.Fatal("changed event must not be accepted as a duplicate")
	}
}

func TestCheckDuplicateAllowsNewEvent(t *testing.T) {
	existing := []domain.Grant{
		{
			Identity: domain.EventIdentity{
				UserFile: "users/alice.json",
				EventID:  "000001",
			},
			Fingerprint: [32]byte{1, 2, 3},
		},
	}

	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000002",
	}

	duplicate, err := CheckDuplicate(existing, identity, [32]byte{4, 5, 6})
	if err != nil {
		t.Fatalf("CheckDuplicate() error = %v", err)
	}

	if duplicate {
		t.Fatal("new event must not be identified as duplicate")
	}
}

func TestCheckDuplicateUsesUserFileAndEventID(t *testing.T) {
	identity := domain.EventIdentity{
		UserFile: "users/alice.json",
		EventID:  "000001",
	}

	existing := []domain.Grant{
		{
			Identity:    identity,
			Fingerprint: [32]byte{1, 2, 3},
		},
	}

	otherUser := domain.EventIdentity{
		UserFile: "users/bob.json",
		EventID:  "000001",
	}

	duplicate, err := CheckDuplicate(existing, otherUser, [32]byte{4, 5, 6})
	if err != nil {
		t.Fatalf("CheckDuplicate() error = %v", err)
	}

	if duplicate {
		t.Fatal("event from another user file must not be a duplicate")
	}
}
