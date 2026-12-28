package firewall

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func testPolicySnapshot() PolicySnapshot {
	return PolicySnapshot{
		Backend:    "test",
		CapturedAt: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "public",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "ssh",
						Name:       "SSH",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{22},
					},
					{
						ID:           "outbound",
						Direction:    PolicyDirectionOutbound,
						Action:       PolicyActionAllow,
						Enabled:      true,
						Origin:       PolicyOriginLocal,
						CanDisable:   true,
						AnyProtocol:  true,
						AnyLocalPort: true,
					},
				},
			},
		},
	}
}

func TestPolicySnapshotValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*PolicySnapshot)
		wantErr bool
	}{
		{
			name: "valid",
		},
		{
			name: "incomplete",
			modify: func(s *PolicySnapshot) {
				s.Complete = false
			},
			wantErr: true,
		},
		{
			name: "missing backend",
			modify: func(s *PolicySnapshot) {
				s.Backend = ""
			},
			wantErr: true,
		},
		{
			name: "missing capture time",
			modify: func(s *PolicySnapshot) {
				s.CapturedAt = time.Time{}
			},
			wantErr: true,
		},
		{
			name: "missing profiles",
			modify: func(s *PolicySnapshot) {
				s.Profiles = nil
			},
			wantErr: true,
		},
		{
			name: "duplicate profile",
			modify: func(s *PolicySnapshot) {
				s.Profiles = append(s.Profiles, s.Profiles[0])
			},
			wantErr: true,
		},
		{
			name: "invalid default action",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].InboundDefault = "unknown"
			},
			wantErr: true,
		},
		{
			name: "duplicate rule ID",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules = append(
					s.Profiles[0].Rules,
					s.Profiles[0].Rules[0],
				)
			},
			wantErr: true,
		},
		{
			name: "invalid rule direction",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].Direction = "unknown"
			},
			wantErr: true,
		},
		{
			name: "invalid rule origin",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].Origin = "unknown"
			},
			wantErr: true,
		},
		{
			name: "zero local port",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].LocalPorts = []uint16{0}
			},
			wantErr: true,
		},
		{
			name: "duplicate local port",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].LocalPorts = []uint16{22, 22}
			},
			wantErr: true,
		},
		{
			name: "any port and explicit port",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].AnyLocalPort = true
			},
			wantErr: true,
		},
		{
			name: "any protocol and explicit protocol",
			modify: func(s *PolicySnapshot) {
				s.Profiles[0].Rules[0].AnyProtocol = true
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot := testPolicySnapshot()

			if test.modify != nil {
				test.modify(&snapshot)
			}

			err := snapshot.Validate()

			if test.wantErr && err == nil {
				t.Fatal("Validate() expected an error")
			}

			if !test.wantErr && err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestPlanSecurePolicyDisablesConflictingRules(t *testing.T) {
	snapshot := testPolicySnapshot()

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if !reflect.DeepEqual(plan.DisableRuleIDs, []string{"ssh"}) {
		t.Fatalf(
			"DisableRuleIDs = %v, want [ssh]",
			plan.DisableRuleIDs,
		)
	}

	if !reflect.DeepEqual(
		plan.SetInboundDefaultBlockFor,
		[]string{"public"},
	) {
		t.Fatalf(
			"SetInboundDefaultBlockFor = %v, want [public]",
			plan.SetInboundDefaultBlockFor,
		)
	}
}

func TestPlanSecurePolicyKeepsPermanentPortRule(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].Rules[0].Protocol = domain.ProtocolTCP
	snapshot.Profiles[0].Rules[0].LocalPorts = []uint16{443}

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if len(plan.DisableRuleIDs) != 0 {
		t.Fatalf(
			"DisableRuleIDs = %v, want no disabled rules",
			plan.DisableRuleIDs,
		)
	}
}

func TestPlanSecurePolicyDisablesRuleWithAdditionalPort(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].Rules[0].LocalPorts = []uint16{443, 8443}

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if !reflect.DeepEqual(plan.DisableRuleIDs, []string{"ssh"}) {
		t.Fatalf(
			"DisableRuleIDs = %v, want [ssh]",
			plan.DisableRuleIDs,
		)
	}
}

func TestPlanSecurePolicyRejectsExternalAllowRule(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].Rules[0].Origin = PolicyOriginExternal
	snapshot.Profiles[0].Rules[0].CanDisable = false

	_, err := PlanSecurePolicy(snapshot, nil)

	if !errors.Is(err, ErrUnmanageablePolicy) {
		t.Fatalf(
			"PlanSecurePolicy() error = %v, want ErrUnmanageablePolicy",
			err,
		)
	}
}

func TestPlanSecurePolicyRejectsUnmodifiableDefault(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].CanChangeInboundDefault = false

	_, err := PlanSecurePolicy(snapshot, nil)

	if !errors.Is(err, ErrUnmanageablePolicy) {
		t.Fatalf(
			"PlanSecurePolicy() error = %v, want ErrUnmanageablePolicy",
			err,
		)
	}
}

func TestPlanSecurePolicyRejectsExternalDefault(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].DefaultOrigin = PolicyOriginExternal

	_, err := PlanSecurePolicy(snapshot, nil)

	if !errors.Is(err, ErrUnmanageablePolicy) {
		t.Fatalf(
			"PlanSecurePolicy() error = %v, want ErrUnmanageablePolicy",
			err,
		)
	}
}

func TestPlanSecurePolicyRejectsInvalidPermanentPorts(t *testing.T) {
	snapshot := testPolicySnapshot()

	tests := []struct {
		name  string
		ports []PermanentPort
	}{
		{
			name: "zero port",
			ports: []PermanentPort{
				{Protocol: domain.ProtocolTCP, Port: 0},
			},
		},
		{
			name: "unsupported protocol",
			ports: []PermanentPort{
				{Protocol: "icmp", Port: 443},
			},
		},
		{
			name: "duplicate port",
			ports: []PermanentPort{
				{Protocol: domain.ProtocolTCP, Port: 443},
				{Protocol: domain.ProtocolTCP, Port: 443},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := PlanSecurePolicy(snapshot, test.ports); err == nil {
				t.Fatal("PlanSecurePolicy() expected an error")
			}
		})
	}
}

func TestPlanSecurePolicySortsPlan(t *testing.T) {
	snapshot := testPolicySnapshot()
	snapshot.Profiles[0].Rules = append(
		snapshot.Profiles[0].Rules,
		PolicyRule{
			ID:           "web",
			Direction:    PolicyDirectionInbound,
			Action:       PolicyActionAllow,
			Enabled:      true,
			Origin:       PolicyOriginLocal,
			CanDisable:   true,
			AnyProtocol:  true,
			AnyLocalPort: true,
		},
		PolicyRule{
			ID:           "api",
			Direction:    PolicyDirectionInbound,
			Action:       PolicyActionAllow,
			Enabled:      true,
			Origin:       PolicyOriginLocal,
			CanDisable:   true,
			AnyProtocol:  true,
			AnyLocalPort: true,
		},
	)

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolUDP, Port: 53},
		{Protocol: domain.ProtocolTCP, Port: 443},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if !reflect.DeepEqual(
		plan.DisableRuleIDs,
		[]string{"api", "ssh", "web"},
	) {
		t.Fatalf("DisableRuleIDs = %v", plan.DisableRuleIDs)
	}

	wantPorts := []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 443},
		{Protocol: domain.ProtocolUDP, Port: 53},
	}

	if !reflect.DeepEqual(plan.PermanentPorts, wantPorts) {
		t.Fatalf(
			"PermanentPorts = %v, want %v",
			plan.PermanentPorts,
			wantPorts,
		)
	}
}
