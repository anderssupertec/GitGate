package firewall

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWindowsFirewallPolicyAuditDecodesNetworkTopology(t *testing.T) {
	data := []byte(`{
		"profiles": [
			{"name":"Domain","default_inbound_action":"Block","allow_inbound_rules":"True","allow_local_firewall_rules":"True"},
			{"name":"Private","default_inbound_action":"Block","allow_inbound_rules":"True","allow_local_firewall_rules":"True"},
			{"name":"Public","default_inbound_action":"Block","allow_inbound_rules":"True","allow_local_firewall_rules":"True"}
		],
		"allow_rules": [],
		"routes": [
			{
				"address_family":"IPv4",
				"destination_prefix":"0.0.0.0/0",
				"interface_index":7,
				"interface_alias":"Ethernet 2",
				"next_hop":"172.19.80.1",
				"state":"Alive"
			}
		],
		"interfaces": [
			{"interface_index":3,"interface_alias":"Ethernet","connected":true},
			{"interface_index":7,"interface_alias":"Ethernet 2","connected":true}
		],
		"network_profiles": [
			{"interface_index":3,"interface_alias":"Ethernet","network_category":"Private"},
			{"interface_index":7,"interface_alias":"Ethernet 2","network_category":"Public"}
		]
	}`)

	var audit WindowsFirewallPolicyAudit
	if err := json.Unmarshal(data, &audit); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if err := audit.Validate(); err != nil {
		t.Fatalf("audit.Validate() error = %v", err)
	}

	if len(audit.Routes) != 1 {
		t.Fatalf("routes = %d, want 1", len(audit.Routes))
	}

	if len(audit.Interfaces) != 2 {
		t.Fatalf("interfaces = %d, want 2", len(audit.Interfaces))
	}

	if len(audit.NetworkProfiles) != 2 {
		t.Fatalf("network profiles = %d, want 2", len(audit.NetworkProfiles))
	}

	external, err := discoverWindowsExternalInterfaces(
		audit.Routes,
		audit.Interfaces,
		audit.NetworkProfiles,
	)
	if err != nil {
		t.Fatalf("discoverWindowsExternalInterfaces() error = %v", err)
	}

	if len(external) != 1 {
		t.Fatalf("external interfaces = %d, want 1", len(external))
	}

	if external[0].InterfaceAlias != "Ethernet 2" {
		t.Errorf(
			"external interface = %q, want Ethernet 2",
			external[0].InterfaceAlias,
		)
	}
}

func TestWindowsFirewallAuditScriptCollectsNetworkTopology(t *testing.T) {
	required := []string{
		"Get-NetRoute -PolicyStore ActiveStore",
		"0.0.0.0/0",
		"::/0",
		"Get-NetAdapter -IncludeHidden",
		"Get-NetConnectionProfile",
		"address_family",
		"destination_prefix",
		"interface_index",
		"interface_alias",
		"network_category",
		"network_profiles",
	}

	for _, expected := range required {
		if !strings.Contains(windowsFirewallAuditScript, expected) {
			t.Errorf("audit script does not contain %q", expected)
		}
	}
}
