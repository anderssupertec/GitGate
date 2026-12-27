package config

import (
	"strings"
	"testing"
)

func TestValidateLinuxFirewallBackend(t *testing.T) {
	tests := []struct {
		name    string
		backend string
		wantErr bool
	}{
		{
			name:    "native nftables",
			backend: LinuxFirewallBackendNFTables,
		},
		{
			name:    "iptables legacy",
			backend: LinuxFirewallBackendIPTables,
		},
		{
			name:    "iptables nft",
			backend: LinuxFirewallBackendIPTablesNFT,
		},
		{
			name: "empty backend",
		},
		{
			name:    "unknown backend",
			backend: "ufw",
			wantErr: true,
		},
		{
			name:    "firewalld",
			backend: "firewalld",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := LoadFrom(strings.NewReader(
				strings.Replace(
					validYAML,
					"firewall:\n  mode: secure",
					"firewall:\n  mode: secure\n  backend: "+test.backend,
					1,
				),
			))

			if test.backend == "" {
				cfg, err = LoadFrom(strings.NewReader(validYAML))
			}

			if test.wantErr {
				if err == nil {
					t.Fatal("LoadFrom() error = nil, want error")
				}
				return
			}

			if err != nil {
				t.Fatalf("LoadFrom() error = %v, want nil", err)
			}

			if cfg.LinuxFirewallBackend != test.backend {
				t.Errorf(
					"LinuxFirewallBackend = %q, want %q",
					cfg.LinuxFirewallBackend,
					test.backend,
				)
			}
		})
	}
}
