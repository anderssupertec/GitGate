package firewall

import (
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
	"net/netip"
)

func TestNewUFWOwnershipRecord(t *testing.T) {
	resource := domain.Resource{
		ServerID:        "11111111-1111-4111-8111-111111111111",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}

	first, err := NewUFWOwnershipRecord(resource)
	if err != nil {
		t.Fatalf("NewUFWOwnershipRecord() error = %v", err)
	}

	second, err := NewUFWOwnershipRecord(resource)
	if err != nil {
		t.Fatalf("NewUFWOwnershipRecord() second error = %v", err)
	}

	if first.ID == second.ID {
		t.Fatal("ownership IDs must be unique")
	}

	if first.State != UFWOwnershipPending {
		t.Fatalf("unexpected initial state: %q", first.State)
	}

	if err := first.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestUFWOwnershipRecordComment(t *testing.T) {
	record := UFWOwnershipRecord{
		ID: "0123456789abcdef0123456789abcdef",
		Resource: domain.Resource{
			ServerID:        "11111111-1111-4111-8111-111111111111",
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		State: UFWOwnershipActive,
	}

	comment, err := record.Comment()
	if err != nil {
		t.Fatalf("Comment() error = %v", err)
	}

	expected := "GitGate-managed:0123456789abcdef0123456789abcdef"
	if comment != expected {
		t.Fatalf("Comment() = %q, want %q", comment, expected)
	}
}

func TestUFWRuleIsGitGateOwnedBy(t *testing.T) {
	record := UFWOwnershipRecord{
		ID: "0123456789abcdef0123456789abcdef",
		Resource: domain.Resource{
			ServerID:        "11111111-1111-4111-8111-111111111111",
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		State: UFWOwnershipActive,
	}

	rule := UFWRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "tcp",
		From:      "192.0.2.10",
		To:        "any",
		ToPort:    "443",
		Comment:   "GitGate-managed:0123456789abcdef0123456789abcdef",
	}

	if !rule.IsGitGateOwnedBy(record) {
		t.Fatal("expected exact active rule to be GitGate-owned")
	}
}

func TestUFWRuleIsNotOwnedWithoutActiveRecord(t *testing.T) {
	record := UFWOwnershipRecord{
		ID: "0123456789abcdef0123456789abcdef",
		Resource: domain.Resource{
			ServerID:        "11111111-1111-4111-8111-111111111111",
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		State: UFWOwnershipPending,
	}

	rule := UFWRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "tcp",
		From:      "192.0.2.10",
		To:        "any",
		ToPort:    "443",
		Comment:   "GitGate-managed:0123456789abcdef0123456789abcdef",
	}

	if rule.IsGitGateOwnedBy(record) {
		t.Fatal("pending record must not establish ownership")
	}

	record.State = UFWOwnershipActive
	rule.Comment = "GitGate-managed:ffffffffffffffffffffffffffffffff"

	if rule.IsGitGateOwnedBy(record) {
		t.Fatal("different comment must not establish ownership")
	}
}

func TestUFWRuleIsNotOwnedWhenRuleIsBroader(t *testing.T) {
	record := UFWOwnershipRecord{
		ID: "0123456789abcdef0123456789abcdef",
		Resource: domain.Resource{
			ServerID:        "11111111-1111-4111-8111-111111111111",
			SourceIP:        netip.MustParseAddr("192.0.2.10"),
			Protocol:        domain.ProtocolTCP,
			DestinationPort: 443,
		},
		State: UFWOwnershipActive,
	}

	rule := UFWRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "tcp",
		From:      "192.0.2.0/24",
		To:        "any",
		ToPort:    "443",
		Comment:   "GitGate-managed:0123456789abcdef0123456789abcdef",
	}

	if rule.IsGitGateOwnedBy(record) {
		t.Fatal("broader rule must not establish exact ownership")
	}
}

func TestUFWOwnershipRecordRejectsInvalidData(t *testing.T) {
	tests := []struct {
		name   string
		record UFWOwnershipRecord
	}{
		{
			name: "invalid ID",
			record: UFWOwnershipRecord{
				ID:    "not-a-valid-id",
				State: UFWOwnershipActive,
			},
		},
		{
			name: "invalid state",
			record: UFWOwnershipRecord{
				ID:    "0123456789abcdef0123456789abcdef",
				State: "unknown",
				Resource: domain.Resource{
					SourceIP:        netip.MustParseAddr("192.0.2.10"),
					Protocol:        domain.ProtocolTCP,
					DestinationPort: 443,
				},
			},
		},
		{
			name: "invalid resource",
			record: UFWOwnershipRecord{
				ID:    "0123456789abcdef0123456789abcdef",
				State: UFWOwnershipActive,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.record.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
