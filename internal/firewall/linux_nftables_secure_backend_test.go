package firewall

import (
	"context"
	"strings"
	"testing"
)

func TestNFTablesFirewallEnsurePreparedAcceptsDropPolicy(t *testing.T) {
	runner := newMockNFTablesBackendCommandRunner()
	prepareMockNFTablesBackendRunner(runner)

	runner.outputs[nftablesBackendCallKey(
		"nft",
		"list",
		"table",
		"inet",
		linuxNFTablesTable,
	)] = strings.Replace(
		nftablesBackendPreparedTableOutput(),
		"policy accept;",
		"policy drop;",
		1,
	)

	fw := newTestNFTablesBackendFirewall(t, runner)

	if err := fw.ensurePrepared(context.Background()); err != nil {
		t.Fatalf("ensurePrepared() rejected Secure Mode policy: %v", err)
	}
}
