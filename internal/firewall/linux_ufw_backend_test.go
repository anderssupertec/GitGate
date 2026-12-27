package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anderssupertec/GitGate/internal/domain"
)

type mockUFWManagedRunner struct {
	rules     string
	calls     [][]string
	addErr    error
	deleteErr error
}

func (m *mockUFWManagedRunner) Run(
	ctx context.Context,
	args ...string,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.calls = append(m.calls, append([]string(nil), args...))

	if len(args) == 2 && args[0] == "show" && args[1] == "added" {
		return []byte(m.rules), nil
	}

	if len(args) > 0 && args[0] == "allow" {
		if m.addErr != nil {
			return nil, m.addErr
		}

		source := args[5]
		protocol := args[3]
		port := args[9]
		comment := args[11]

		m.rules += fmt.Sprintf(
			"ufw allow proto %s from %s to any port %s comment '%s'\n",
			protocol,
			source,
			port,
			comment,
		)

		return []byte("Rules updated"), nil
	}

	if len(args) > 1 &&
		args[0] == "--force" &&
		args[1] == "delete" {
		if m.deleteErr != nil {
			return nil, m.deleteErr
		}

		comment := args[len(args)-1]
		lines := strings.Split(m.rules, "\n")
		kept := make([]string, 0, len(lines))

		for _, line := range lines {
			if !strings.Contains(line, comment) {
				if line != "" {
					kept = append(kept, line)
				}
			}
		}

		if len(kept) > 0 {
			m.rules = strings.Join(kept, "\n") + "\n"
		} else {
			m.rules = ""
		}

		return []byte("Rules updated"), nil
	}

	return nil, fmt.Errorf("unexpected UFW command: %v", args)
}

func testUFWResource() domain.Resource {
	return domain.Resource{
		ServerID:        "11111111-1111-4111-8111-111111111111",
		SourceIP:        netip.MustParseAddr("192.0.2.10"),
		Protocol:        domain.ProtocolTCP,
		DestinationPort: 443,
	}
}

func newTestUFWManagedFirewall(
	t *testing.T,
	runner *mockUFWManagedRunner,
) *UFWManagedFirewall {
	t.Helper()

	storePath := filepath.Join(t.TempDir(), "ownership.jsonl")

	store, err := OpenUFWOwnershipStore(storePath)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close ownership store: %v", err)
		}
	})

	return &UFWManagedFirewall{
		inventory: &UFWFirewall{
			runner: runner,
		},
		ownership: store,
	}
}

func countUFWCommands(
	runner *mockUFWManagedRunner,
	firstArgument string,
) int {
	count := 0

	for _, call := range runner.calls {
		if len(call) > 0 && call[0] == firstArgument {
			count++
		}
	}

	return count
}

func TestUFWManagedFirewallAllowCreatesOwnedRule(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatalf("Allow() error = %v", err)
	}

	if countUFWCommands(runner, "allow") != 1 {
		t.Fatal("expected exactly one UFW allow command")
	}

	inventory, err := ParseUFWInventory(runner.rules)
	if err != nil {
		t.Fatal(err)
	}

	if len(inventory.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(inventory.Rules))
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("ownership records = %d, want 1", len(records))
	}

	if records[0].State != UFWOwnershipActive {
		t.Fatalf(
			"ownership state = %q, want active",
			records[0].State,
		)
	}

	if !inventory.Rules[0].IsGitGateOwnedBy(records[0]) {
		t.Fatal("created UFW rule is not recognized as GitGate-owned")
	}
}

func TestUFWManagedFirewallAllowIsIdempotent(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatal(err)
	}

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatal(err)
	}

	if countUFWCommands(runner, "allow") != 1 {
		t.Fatal("repeated Allow() created another UFW rule")
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("ownership records = %d, want 1", len(records))
	}
}

func TestUFWManagedFirewallAllowRejectsExistingRule(t *testing.T) {
	runner := &mockUFWManagedRunner{
		rules: "ufw allow proto tcp from 192.0.2.0/24 to any port 443\n",
	}

	firewall := newTestUFWManagedFirewall(t, runner)

	err := firewall.Allow(context.Background(), testUFWResource())
	if err == nil {
		t.Fatal("expected conflicting rule error")
	}

	if countUFWCommands(runner, "allow") != 0 {
		t.Fatal("UFW was modified despite an existing conflicting rule")
	}

	records, loadErr := firewall.ownership.Load(context.Background())
	if loadErr != nil {
		t.Fatal(loadErr)
	}

	if len(records) != 0 {
		t.Fatal("ownership record created despite pre-existing conflict")
	}
}

func TestUFWManagedFirewallAllowKeepsPendingAfterCommandFailure(t *testing.T) {
	expected := errors.New("permission denied")

	runner := &mockUFWManagedRunner{
		addErr: expected,
	}

	firewall := newTestUFWManagedFirewall(t, runner)

	err := firewall.Allow(context.Background(), testUFWResource())
	if !errors.Is(err, expected) {
		t.Fatalf("Allow() error = %v, want wrapped command error", err)
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("ownership records = %d, want 1", len(records))
	}

	if records[0].State != UFWOwnershipPending {
		t.Fatalf(
			"ownership state = %q, want pending",
			records[0].State,
		)
	}
}

func TestUFWManagedFirewallAllowRejectsPendingRecord(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	record, err := NewUFWOwnershipRecord(testUFWResource())
	if err != nil {
		t.Fatal(err)
	}

	if err := firewall.ownership.SavePending(
		context.Background(),
		record,
	); err != nil {
		t.Fatal(err)
	}

	if err := firewall.Allow(
		context.Background(),
		testUFWResource(),
	); err == nil {
		t.Fatal("expected pending ownership error")
	}

	if countUFWCommands(runner, "allow") != 0 {
		t.Fatal("pending ownership unexpectedly caused a firewall mutation")
	}
}

func TestUFWManagedFirewallDenyRemovesOwnedRule(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatal(err)
	}

	if err := firewall.Deny(context.Background(), resource); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}

	if countUFWCommands(runner, "--force") != 1 {
		t.Fatal("expected exactly one UFW delete command")
	}

	if strings.TrimSpace(runner.rules) != "" {
		t.Fatalf("UFW rules remain after deletion: %s", runner.rules)
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 0 {
		t.Fatalf("ownership records = %d, want 0", len(records))
	}
}

func TestUFWManagedFirewallDenyDoesNotDeleteAdministratorRule(t *testing.T) {
	runner := &mockUFWManagedRunner{
		rules: "ufw allow 22/tcp\n",
	}

	firewall := newTestUFWManagedFirewall(t, runner)

	if err := firewall.Deny(
		context.Background(),
		testUFWResource(),
	); err != nil {
		t.Fatal(err)
	}

	if countUFWCommands(runner, "--force") != 0 {
		t.Fatal("Deny() modified UFW without an ownership record")
	}

	if !strings.Contains(runner.rules, "ufw allow 22/tcp") {
		t.Fatal("administrator rule was removed")
	}
}

func TestUFWManagedFirewallDenyRejectsPendingRecord(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	record, err := NewUFWOwnershipRecord(testUFWResource())
	if err != nil {
		t.Fatal(err)
	}

	if err := firewall.ownership.SavePending(
		context.Background(),
		record,
	); err != nil {
		t.Fatal(err)
	}

	if err := firewall.Deny(
		context.Background(),
		testUFWResource(),
	); err == nil {
		t.Fatal("expected pending ownership error")
	}

	if countUFWCommands(runner, "--force") != 0 {
		t.Fatal("pending record caused a firewall deletion")
	}
}

func TestUFWManagedFirewallDenyKeepsRecordAfterDeleteFailure(t *testing.T) {
	runner := &mockUFWManagedRunner{
		deleteErr: errors.New("UFW delete failed"),
	}

	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()

	if err := firewall.Allow(context.Background(), resource); err != nil {
		t.Fatal(err)
	}

	if err := firewall.Deny(context.Background(), resource); err == nil {
		t.Fatal("expected delete failure")
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 || records[0].State != UFWOwnershipActive {
		t.Fatal("ownership record was removed despite failed deletion")
	}
}

func TestUFWManagedFirewallDenyRemovesRecordWhenRuleAlreadyAbsent(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()

	record, err := NewUFWOwnershipRecord(resource)
	if err != nil {
		t.Fatal(err)
	}

	if err := firewall.ownership.SavePending(
		context.Background(),
		record,
	); err != nil {
		t.Fatal(err)
	}

	comment, err := record.Comment()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := runner.Run(
		context.Background(),
		"allow",
		"in",
		"proto",
		"tcp",
		"from",
		resource.SourceIP.String(),
		"to",
		"any",
		"port",
		"443",
		"comment",
		comment,
	); err != nil {
		t.Fatal(err)
	}

	if err := firewall.ownership.Activate(
		context.Background(),
		record.ID,
	); err != nil {
		t.Fatal(err)
	}

	runner.rules = ""

	if err := firewall.Deny(context.Background(), resource); err != nil {
		t.Fatal(err)
	}

	records, err := firewall.ownership.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 0 {
		t.Fatal("ownership record was not removed after confirmed rule absence")
	}
}

func TestUFWManagedFirewallRejectsInvalidResource(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	resource := testUFWResource()
	resource.SourceIP = netip.Addr{}

	if err := firewall.Allow(context.Background(), resource); err == nil {
		t.Fatal("expected invalid resource error")
	}
}

func TestUFWManagedFirewallRejectsNilContext(t *testing.T) {
	runner := &mockUFWManagedRunner{}
	firewall := newTestUFWManagedFirewall(t, runner)

	if err := firewall.Allow(nil, testUFWResource()); err == nil {
		t.Fatal("expected nil context error")
	}

	if err := firewall.Deny(nil, testUFWResource()); err == nil {
		t.Fatal("expected nil context error")
	}
}

func TestUFWManagedFirewallRejectsNilBackend(t *testing.T) {
	var firewall *UFWManagedFirewall

	if err := firewall.Allow(
		context.Background(),
		testUFWResource(),
	); err == nil {
		t.Fatal("expected uninitialized backend error")
	}

	if err := firewall.Deny(
		context.Background(),
		testUFWResource(),
	); err == nil {
		t.Fatal("expected uninitialized backend error")
	}
}

func TestUFWManagedFirewallRejectsCorruptOwnershipStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership.jsonl")

	if err := os.WriteFile(path, []byte("{invalid}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := OpenUFWOwnershipStore(path); err == nil {
		t.Fatal("expected corrupt ownership store error")
	}
}
