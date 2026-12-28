package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

const nftablesPolicyTestRuleset = `{
  "nftables": [
    {"metainfo":{"version":1,"release":"1.0.9","json_schema_version":1}},
    {"table":{"family":"inet","name":"filter"}},
    {"chain":{
      "family":"inet","table":"filter","name":"input",
      "type":"filter","hook":"input","prio":0,"policy":"accept"
    }},
    {"rule":{
      "family":"inet","table":"filter","chain":"input","handle":12,
      "expr":[
        {"match":{
          "op":"==",
          "left":{"meta":{"key":"l4proto"}},
          "right":"tcp"
        }},
        {"match":{
          "op":"==",
          "left":{"payload":{"protocol":"tcp","field":"dport"}},
          "right":443
        }},
        {"counter":{"packets":0,"bytes":0}},
        {"accept":null}
      ]
    }},
    {"rule":{
      "family":"inet","table":"filter","chain":"input","handle":13,
      "expr":[
        {"match":{
          "op":"==",
          "left":{"meta":{"key":"l4proto"}},
          "right":"udp"
        }},
        {"match":{
          "op":"==",
          "left":{"payload":{"protocol":"udp","field":"dport"}},
          "right":[53,123]
        }},
        {"drop":null}
      ]
    }}
  ]
}`

func TestParseNFTablesPolicySnapshot(t *testing.T) {
	capturedAt := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	snapshot, err := parseNFTablesPolicySnapshot(
		nftablesPolicyTestRuleset,
		capturedAt,
	)
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}

	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false, want true")
	}
	if snapshot.Backend != string(LinuxFirewallNFTables) {
		t.Fatalf("Backend = %q", snapshot.Backend)
	}
	if !snapshot.CapturedAt.Equal(capturedAt) {
		t.Fatalf("CapturedAt = %v, want %v", snapshot.CapturedAt, capturedAt)
	}
	if len(snapshot.Profiles) != 1 {
		t.Fatalf("Profiles count = %d, want 1", len(snapshot.Profiles))
	}

	profile := snapshot.Profiles[0]
	if profile.Name != "inet/filter/input" {
		t.Fatalf("profile name = %q", profile.Name)
	}
	if profile.InboundDefault != PolicyActionAllow {
		t.Fatalf("InboundDefault = %q, want allow", profile.InboundDefault)
	}
	if !profile.CanChangeInboundDefault {
		t.Fatal("CanChangeInboundDefault = false, want true")
	}
	if len(profile.Rules) != 2 {
		t.Fatalf("Rules count = %d, want 2", len(profile.Rules))
	}

	https := profile.Rules[0]
	if https.ID != "handle:12" {
		t.Fatalf("HTTPS rule ID = %q", https.ID)
	}
	if https.Action != PolicyActionAllow {
		t.Fatalf("HTTPS action = %q, want allow", https.Action)
	}
	if https.Protocol != domain.ProtocolTCP || https.AnyProtocol {
		t.Fatalf("HTTPS protocol fields are incorrect: %#v", https)
	}
	if https.AnyLocalPort {
		t.Fatal("HTTPS AnyLocalPort = true, want false")
	}
	if len(https.LocalPorts) != 1 || https.LocalPorts[0] != 443 {
		t.Fatalf("HTTPS LocalPorts = %v, want [443]", https.LocalPorts)
	}

	dns := profile.Rules[1]
	if dns.ID != "handle:13" {
		t.Fatalf("DNS rule ID = %q", dns.ID)
	}
	if dns.Action != PolicyActionBlock {
		t.Fatalf("DNS action = %q, want block", dns.Action)
	}
	if dns.Protocol != domain.ProtocolUDP || dns.AnyProtocol {
		t.Fatalf("DNS protocol fields are incorrect: %#v", dns)
	}
	if len(dns.LocalPorts) != 2 ||
		dns.LocalPorts[0] != 53 ||
		dns.LocalPorts[1] != 123 {
		t.Fatalf("DNS LocalPorts = %v, want [53 123]", dns.LocalPorts)
	}
}

func TestParseNFTablesPolicySnapshotSupportsMultipleInputProfiles(t *testing.T) {
	input := `{
	  "nftables": [
	    {"chain":{
	      "family":"ip","table":"filter","name":"input",
	      "type":"filter","hook":"input","prio":0,"policy":"drop"
	    }},
	    {"chain":{
	      "family":"ip6","table":"filter","name":"input",
	      "type":"filter","hook":"input","prio":0,"policy":"accept"
	    }},
	    {"rule":{
	      "family":"ip","table":"filter","chain":"input","handle":7,
	      "expr":[{"accept":null}]
	    }},
	    {"rule":{
	      "family":"ip6","table":"filter","chain":"input","handle":7,
	      "expr":[{"drop":null}]
	    }}
	  ]
	}`

	snapshot, err := parseNFTablesPolicySnapshot(input, time.Now().UTC())
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}
	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false, want true")
	}
	if len(snapshot.Profiles) != 2 {
		t.Fatalf("Profiles count = %d, want 2", len(snapshot.Profiles))
	}

	if snapshot.Profiles[0].Name != "ip/filter/input" ||
		snapshot.Profiles[1].Name != "ip6/filter/input" {
		t.Fatalf("unexpected profile names: %q, %q",
			snapshot.Profiles[0].Name,
			snapshot.Profiles[1].Name,
		)
	}

	if snapshot.Profiles[0].Rules[0].ID != "handle:7" ||
		snapshot.Profiles[1].Rules[0].ID != "handle:7" {
		t.Fatal("expected chain-scoped rule IDs to allow the same handle")
	}
}

func TestParseNFTablesPolicySnapshotMarksUnsupportedExpressionsIncomplete(t *testing.T) {
	input := `{
	  "nftables": [
	    {"chain":{
	      "family":"inet","table":"filter","name":"input",
	      "type":"filter","hook":"input","prio":0,"policy":"accept"
	    }},
	    {"rule":{
	      "family":"inet","table":"filter","chain":"input","handle":1,
	      "expr":[
	        {"match":{
	          "op":"==",
	          "left":{"payload":{"protocol":"ip","field":"saddr"}},
	          "right":"192.0.2.10"
	        }},
	        {"accept":null}
	      ]
	    }}
	  ]
	}`

	snapshot, err := parseNFTablesPolicySnapshot(input, time.Now().UTC())
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}
	if snapshot.Complete {
		t.Fatal("snapshot.Complete = true, want false for unsupported expression")
	}
}

func TestParseNFTablesPolicySnapshotMarksUnknownHookIncomplete(t *testing.T) {
	input := `{
	  "nftables": [
	    {"chain":{
	      "family":"inet","table":"filter","name":"ingress",
	      "type":"filter","hook":"ingress","prio":0,"policy":"accept"
	    }},
	    {"chain":{
	      "family":"inet","table":"filter","name":"input",
	      "type":"filter","hook":"input","prio":0,"policy":"accept"
	    }}
	  ]
	}`

	snapshot, err := parseNFTablesPolicySnapshot(input, time.Now().UTC())
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}
	if snapshot.Complete {
		t.Fatal("snapshot.Complete = true, want false for ingress hook")
	}
}

func TestParseNFTablesPolicySnapshotRejectsUnsupportedBaseChainType(t *testing.T) {
	input := `{
	  "nftables": [
	    {"chain":{
	      "family":"inet","table":"nat","name":"input",
	      "type":"nat","hook":"input","prio":0,"policy":"accept"
	    }}
	  ]
	}`

	snapshot, err := parseNFTablesPolicySnapshot(input, time.Now().UTC())
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}
	if snapshot.Complete {
		t.Fatal("snapshot.Complete = true, want false for NAT input chain")
	}
}

func TestParseNFTablesPolicySnapshotRejectsUnknownDefaultPolicy(t *testing.T) {
	input := `{
	  "nftables": [
	    {"chain":{
	      "family":"inet","table":"filter","name":"input",
	      "type":"filter","hook":"input","prio":0
	    }}
	  ]
	}`

	snapshot, err := parseNFTablesPolicySnapshot(input, time.Now().UTC())
	if err != nil {
		t.Fatalf("parseNFTablesPolicySnapshot() error = %v", err)
	}
	if snapshot.Complete {
		t.Fatal("snapshot.Complete = true, want false for missing policy")
	}
}

func TestParseNFTablesPolicySnapshotRejectsMalformedJSON(t *testing.T) {
	_, err := parseNFTablesPolicySnapshot(
		`{"nftables":[`,
		time.Now().UTC(),
	)
	if err == nil {
		t.Fatal("expected JSON decoding error")
	}
}

func TestParseNFTablesPolicySnapshotRejectsMissingCaptureTime(t *testing.T) {
	_, err := parseNFTablesPolicySnapshot(
		nftablesPolicyTestRuleset,
		time.Time{},
	)
	if err == nil {
		t.Fatal("expected error for zero capture time")
	}
}

func TestCollectNFTablesPolicySnapshotUsesReadOnlyJSONCommand(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		outputs: map[string]string{
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	snapshot, err := collectNFTablesPolicySnapshot(
		context.Background(),
		runner,
	)
	if err != nil {
		t.Fatalf("collectNFTablesPolicySnapshot() error = %v", err)
	}
	if !snapshot.Complete {
		t.Fatal("snapshot.Complete = false, want true")
	}

	if len(runner.outputs) != 1 {
		t.Fatalf("unexpected command output map: %v", runner.outputs)
	}
}

func TestCollectNFTablesPolicySnapshotRejectsMissingCommand(t *testing.T) {
	runner := &mockLinuxCommandRunner{}

	_, err := collectNFTablesPolicySnapshot(context.Background(), runner)
	if err == nil {
		t.Fatal("expected error for unavailable nft command")
	}
}

func TestCollectNFTablesPolicySnapshotPropagatesCommandError(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		errors: map[string]error{
			"nft -j list ruleset": errors.New("permission denied"),
		},
	}

	_, err := collectNFTablesPolicySnapshot(context.Background(), runner)
	if err == nil {
		t.Fatal("expected command error")
	}
}

func TestCollectNFTablesPolicySnapshotRejectsNilContext(t *testing.T) {
	_, err := collectNFTablesPolicySnapshot(nil, &mockLinuxCommandRunner{})
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestCollectNFTablesPolicySnapshotRejectsNilRunner(t *testing.T) {
	_, err := collectNFTablesPolicySnapshot(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error for nil runner")
	}
}

func TestCollectNFTablesPolicySnapshotDoesNotModifyFirewall(t *testing.T) {
	runner := &mockLinuxCommandRunner{
		available: map[string]bool{"nft": true},
		outputs: map[string]string{
			"nft -j list ruleset": nftablesPolicyTestRuleset,
		},
	}

	_, err := collectNFTablesPolicySnapshot(context.Background(), runner)
	if err != nil {
		t.Fatalf("collectNFTablesPolicySnapshot() error = %v", err)
	}

	for command := range runner.outputs {
		if strings.Contains(command, "add ") ||
			strings.Contains(command, "delete ") ||
			strings.Contains(command, "flush ") ||
			strings.Contains(command, "insert ") ||
			strings.Contains(command, "replace ") {
			t.Fatalf("collector attempted a modifying command: %q", command)
		}
	}
}
