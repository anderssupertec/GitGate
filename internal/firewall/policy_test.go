package firewall

import (
	"reflect"
	"testing"
	"time"

	"github.com/anderssupertec/GitGate/internal/domain"
)

func TestPlanSecurePolicyDisablesConflictingRules(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "input",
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
						ID:         "web",
						Name:       "Web",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{80, 443},
					},
				},
			},
		},
	}

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if !reflect.DeepEqual(plan.DisableRules, []PolicyRuleRef{
		{ProfileName: "input", RuleID: "web"},
	}) {
		t.Fatalf("DisableRules = %#v, want input/web", plan.DisableRules)
	}

	if !reflect.DeepEqual(plan.SetInboundDefaultBlockFor, []string{"input"}) {
		t.Fatalf(
			"SetInboundDefaultBlockFor = %#v, want [input]",
			plan.SetInboundDefaultBlockFor,
		)
	}

	if !reflect.DeepEqual(plan.PermanentPorts, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 22},
	}) {
		t.Fatalf("PermanentPorts = %#v, unexpected value", plan.PermanentPorts)
	}
}

func TestPlanSecurePolicyAllowsFullyCoveredRule(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "input",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "web",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{80, 443},
					},
				},
			},
		},
	}

	plan, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 80},
		{Protocol: domain.ProtocolTCP, Port: 443},
	})
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	if len(plan.DisableRules) != 0 {
		t.Fatalf("DisableRules = %#v, want empty", plan.DisableRules)
	}
}

func TestPlanSecurePolicyRejectsIncompleteSnapshot(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   false,
	}

	_, err := PlanSecurePolicy(snapshot, nil)
	if err == nil {
		t.Fatal("PlanSecurePolicy() expected error for incomplete snapshot")
	}
}

func TestPlanSecurePolicyRejectsExternalAllowRule(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "input",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "external",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginExternal,
						CanDisable: false,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{8080},
					},
				},
			},
		},
	}

	_, err := PlanSecurePolicy(snapshot, nil)
	if err == nil {
		t.Fatal("PlanSecurePolicy() expected error for external allow rule")
	}
}

func TestPlanSecurePolicyRejectsUnmodifiableDefault(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "input",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginExternal,
				CanChangeInboundDefault: false,
			},
		},
	}

	_, err := PlanSecurePolicy(snapshot, nil)
	if err == nil {
		t.Fatal("PlanSecurePolicy() expected error for unmodifiable default")
	}
}

func TestPlanSecurePolicyRejectsInvalidPermanentPort(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   true,
	}

	_, err := PlanSecurePolicy(snapshot, []PermanentPort{
		{Protocol: domain.ProtocolTCP, Port: 0},
	})
	if err == nil {
		t.Fatal("PlanSecurePolicy() expected error for port zero")
	}
}

func TestPlanSecurePolicySortsDisableRules(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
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
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{22},
					},
				},
			},
			{
				Name:                    "private",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "web",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{80},
					},
					{
						ID:         "api",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{8080},
					},
				},
			},
		},
	}

	plan, err := PlanSecurePolicy(snapshot, nil)
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	want := []PolicyRuleRef{
		{ProfileName: "private", RuleID: "api"},
		{ProfileName: "private", RuleID: "web"},
		{ProfileName: "public", RuleID: "ssh"},
	}

	if !reflect.DeepEqual(plan.DisableRules, want) {
		t.Fatalf("DisableRules = %#v, want %#v", plan.DisableRules, want)
	}
}

func TestPlanSecurePolicyAllowsSameRuleIDInDifferentProfiles(t *testing.T) {
	snapshot := PolicySnapshot{
		Backend:    "nftables",
		CapturedAt: time.Now().UTC(),
		Complete:   true,
		Profiles: []PolicyProfile{
			{
				Name:                    "private",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "ssh",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{22},
					},
				},
			},
			{
				Name:                    "public",
				Enabled:                 true,
				InboundDefault:          PolicyActionAllow,
				DefaultOrigin:           PolicyOriginLocal,
				CanChangeInboundDefault: true,
				Rules: []PolicyRule{
					{
						ID:         "ssh",
						Direction:  PolicyDirectionInbound,
						Action:     PolicyActionAllow,
						Enabled:    true,
						Origin:     PolicyOriginLocal,
						CanDisable: true,
						Protocol:   domain.ProtocolTCP,
						LocalPorts: []uint16{2222},
					},
				},
			},
		},
	}

	plan, err := PlanSecurePolicy(snapshot, nil)
	if err != nil {
		t.Fatalf("PlanSecurePolicy() error = %v", err)
	}

	want := []PolicyRuleRef{
		{ProfileName: "private", RuleID: "ssh"},
		{ProfileName: "public", RuleID: "ssh"},
	}

	if !reflect.DeepEqual(plan.DisableRules, want) {
		t.Fatalf("DisableRules = %#v, want %#v", plan.DisableRules, want)
	}
}
