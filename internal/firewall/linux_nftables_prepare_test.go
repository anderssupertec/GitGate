package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type nftablesCommandCall struct {
	command string
	args    []string
}

type mockNFTablesPrepareRunner struct {
	available bool
	outputs   map[string]string
	errors    map[string]error
	calls     []nftablesCommandCall
}

func newMockNFTablesPrepareRunner() *mockNFTablesPrepareRunner {
	return &mockNFTablesPrepareRunner{
		available: true,
		outputs:   make(map[string]string),
		errors:    make(map[string]error),
	}
}

func nftablesCallKey(args ...string) string {
	return "nft " + strings.Join(args, " ")
}

func (m *mockNFTablesPrepareRunner) LookPath(
	command string,
) (string, error) {
	if command == "nft" && m.available {
		return "/usr/sbin/nft", nil
	}

	return "", errors.New("command not found")
}

func (m *mockNFTablesPrepareRunner) Run(
	_ context.Context,
	command string,
	args ...string,
) (string, error) {
	copiedArgs := append([]string(nil), args...)

	m.calls = append(m.calls, nftablesCommandCall{
		command: command,
		args:    copiedArgs,
	})

	key := nftablesCallKey(args...)

	if err := m.errors[key]; err != nil {
		return m.outputs[key], err
	}

	return m.outputs[key], nil
}

func preparedNFTablesTable() string {
	return `table inet gitgate {
	comment "` + linuxNFTablesTableMarker + `"
	chain input {
		type filter hook input priority filter; policy accept;
		comment "` + linuxNFTablesChainMarker + `"
	}
}
`
}

func prepareMockNFTablesRunner(
	runner *mockNFTablesPrepareRunner,
) {
	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet filter\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = preparedNFTablesTable()
}

func hasNFTablesCall(
	calls []nftablesCommandCall,
	args ...string,
) bool {
	expected := nftablesCallKey(args...)

	for _, call := range calls {
		if nftablesCallKey(call.args...) == expected {
			return true
		}
	}

	return false
}

func TestPrepareNFTablesFirewallCreatesTableAndChain(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet filter\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = preparedNFTablesTable()

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf("prepareNFTablesFirewall() error = %v", err)
	}

	if !hasNFTablesCall(
		runner.calls,
		"add",
		"table",
		"inet",
		linuxNFTablesTable,
		"{",
		"comment",
		`"`+linuxNFTablesTableMarker+`"`,
		";",
		"}",
	) {
		t.Fatal("GitGate table was not created with ownership marker")
	}

	if !hasNFTablesCall(
		runner.calls,
		"add",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"type",
		"filter",
		"hook",
		"input",
		"priority",
		"filter",
		";",
		"policy",
		"accept",
		";",
		"comment",
		`"`+linuxNFTablesChainMarker+`"`,
		";",
		"}",
	) {
		t.Fatal("GitGate input chain was not created correctly")
	}
}

func TestPrepareNFTablesFirewallIsIdempotent(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()
	prepareMockNFTablesRunner(runner)

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet filter\ntable inet gitgate\n"

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf("prepareNFTablesFirewall() error = %v", err)
	}

	if hasNFTablesCall(
		runner.calls,
		"add",
		"table",
		"inet",
		linuxNFTablesTable,
		"{",
		"comment",
		`"`+linuxNFTablesTableMarker+`"`,
		";",
		"}",
	) {
		t.Fatal("preparation recreated an existing table")
	}

	if hasNFTablesCall(
		runner.calls,
		"add",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"type",
	) {
		t.Fatal("preparation recreated an existing chain")
	}
}

func TestPrepareNFTablesFirewallAcceptsDropPolicy(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()
	prepareMockNFTablesRunner(runner)

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet filter\ntable inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = `table inet gitgate {
	comment "` + linuxNFTablesTableMarker + `"
	chain input {
		type filter hook input priority filter; policy drop;
		comment "` + linuxNFTablesChainMarker + `"
	}
}
`

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf("prepareNFTablesFirewall() rejected drop policy: %v", err)
	}
}

func TestPrepareNFTablesFirewallRejectsUnownedTable(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = "table inet gitgate {\n}\n"

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unowned table")
	}

	if hasNFTablesCall(
		runner.calls,
		"delete",
		"table",
		"inet",
		linuxNFTablesTable,
	) {
		t.Fatal("preparation deleted an unowned table")
	}
}

func TestPrepareNFTablesFirewallRejectsMissingChain(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = "table inet gitgate {\n" +
		"\tcomment \"" + linuxNFTablesTableMarker + "\"\n" +
		"}\n"

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for missing chain")
	}
}

func TestPrepareNFTablesFirewallRejectsChainWithoutOwnershipMarker(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = `table inet gitgate {
	comment "` + linuxNFTablesTableMarker + `"
	chain input {
		type filter hook input priority filter; policy accept;
	}
}
`

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for chain without ownership marker")
	}
}

func TestPrepareNFTablesFirewallRejectsWrongHook(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = `table inet gitgate {
	comment "` + linuxNFTablesTableMarker + `"
	chain input {
		type filter hook forward priority filter; policy accept;
		comment "` + linuxNFTablesChainMarker + `"
	}
}
`

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for wrong chain hook")
	}
}

func TestPrepareNFTablesFirewallRejectsWrongPolicy(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = "table inet gitgate\n"

	runner.outputs[nftablesCallKey(
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = `table inet gitgate {
	comment "` + linuxNFTablesTableMarker + `"
	chain input {
		type filter hook input priority filter; policy queue;
		comment "` + linuxNFTablesChainMarker + `"
	}
}
`

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error for unsupported chain policy")
	}
}

func TestPrepareNFTablesFirewallRollsBackTableWhenChainCreationFails(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.outputs[nftablesCallKey(
		"list",
		"tables",
	)] = ""

	runner.errors[nftablesCallKey(
		"add",
		"chain",
		"inet",
		linuxNFTablesTable,
		linuxNFTablesChain,
		"{",
		"type",
		"filter",
		"hook",
		"input",
		"priority",
		"filter",
		";",
		"policy",
		"accept",
		";",
		"comment",
		`"`+linuxNFTablesChainMarker+`"`,
		";",
		"}",
	)] = errors.New("permission denied")

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error when chain creation fails")
	}

	if !hasNFTablesCall(
		runner.calls,
		"delete",
		"table",
		"inet",
		linuxNFTablesTable,
	) {
		t.Fatal("preparation did not roll back newly created table")
	}
}

func TestPrepareNFTablesFirewallRejectsMissingCommand(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()
	runner.available = false

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error when nft is unavailable")
	}

	if len(runner.calls) != 0 {
		t.Fatalf("unexpected command calls: %v", runner.calls)
	}
}

func TestPrepareNFTablesFirewallPropagatesListError(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	runner.errors[nftablesCallKey(
		"list",
		"tables",
	)] = errors.New("permission denied")

	err := prepareNFTablesFirewall(
		context.Background(),
		runner,
	)
	if err == nil {
		t.Fatal("expected error when listing tables fails")
	}
}

func TestPrepareNFTablesFirewallRejectsNilContext(t *testing.T) {
	runner := newMockNFTablesPrepareRunner()

	err := prepareNFTablesFirewall(nil, runner)
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestPrepareNFTablesFirewallRejectsNilRunner(t *testing.T) {
	err := prepareNFTablesFirewall(
		context.Background(),
		nil,
	)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestInspectNFTablesInputChainRejectsDuplicateChains(t *testing.T) {
	output := `table inet gitgate {
	chain input {
		type filter hook input priority filter; policy accept;
		comment "` + linuxNFTablesChainMarker + `"
	}
	chain input {
		type filter hook input priority filter; policy accept;
		comment "` + linuxNFTablesChainMarker + `"
	}
}
`

	_, err := inspectNFTablesInputChain(output)
	if err == nil {
		t.Fatal("expected error for duplicate input chains")
	}
}
