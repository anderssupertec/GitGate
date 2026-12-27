package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/anderssupertec/GitGate/internal/domain"
)

// UFWManagedFirewall implements GitGate-owned UFW rule management.
//
// The ownership journal is local to the host. A rule is never considered
// GitGate-owned based on its comment alone.
type UFWManagedFirewall struct {
	mu        sync.Mutex
	inventory *UFWFirewall
	ownership *UFWOwnershipStore
}

// NewUFWManagedFirewall creates a managed UFW backend.
func NewUFWManagedFirewall(
	ownershipPath string,
) (*UFWManagedFirewall, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}

	inventory, err := NewUFWFirewall()
	if err != nil {
		return nil, err
	}

	ownership, err := OpenUFWOwnershipStore(ownershipPath)
	if err != nil {
		return nil, fmt.Errorf(
			"open UFW ownership registry: %w",
			err,
		)
	}

	return &UFWManagedFirewall{
		inventory: inventory,
		ownership: ownership,
	}, nil
}

// Close closes the local ownership registry.
func (f *UFWManagedFirewall) Close() error {
	if f == nil || f.ownership == nil {
		return nil
	}

	return f.ownership.Close()
}

// Allow creates or verifies an exact GitGate-managed UFW rule.
func (f *UFWManagedFirewall) Allow(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx, resource); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	records, err := f.ownership.Load(ctx)
	if err != nil {
		return fmt.Errorf("load UFW ownership registry: %w", err)
	}

	var record *UFWOwnershipRecord

	for i := range records {
		if records[i].Resource != resource {
			continue
		}

		if record != nil {
			return errors.New(
				"multiple UFW ownership records exist for the resource",
			)
		}

		copy := records[i]
		record = &copy
	}

	if record != nil && record.State == UFWOwnershipPending {
		return errors.New(
			"UFW ownership is pending; automatic recovery is unsafe",
		)
	}

	if record != nil && record.State != UFWOwnershipActive {
		return fmt.Errorf(
			"unsupported UFW ownership state %q",
			record.State,
		)
	}

	var comment string

	if record == nil {
		inventory, err := f.inventory.Inspect(ctx)
		if err != nil {
			return fmt.Errorf("inspect UFW before adding rule: %w", err)
		}

		if _, err := inspectOwnedUFWRule(inventory, resource, ""); err != nil {
			return fmt.Errorf(
				"UFW rule conflicts with requested resource: %w",
				err,
			)
		}

		created, err := NewUFWOwnershipRecord(resource)
		if err != nil {
			return err
		}

		comment, err = created.Comment()
		if err != nil {
			return err
		}

		if err := f.ownership.SavePending(ctx, created); err != nil {
			return fmt.Errorf(
				"save pending UFW ownership: %w",
				err,
			)
		}

		record = &created
	} else {
		comment, err = record.Comment()
		if err != nil {
			return err
		}
	}

	inventory, err := f.inventory.Inspect(ctx)
	if err != nil {
		return fmt.Errorf("inspect UFW before adding rule: %w", err)
	}

	owned, err := inspectOwnedUFWRule(
		inventory,
		resource,
		comment,
	)
	if err != nil {
		return err
	}

	if !owned {
		args := buildUFWRuleArgs("allow", resource, comment)

		if err := f.run(ctx, args...); err != nil {
			return fmt.Errorf("add UFW rule: %w", err)
		}
	}

	inventory, err = f.inventory.Inspect(ctx)
	if err != nil {
		return fmt.Errorf("verify added UFW rule: %w", err)
	}

	owned, err = inspectOwnedUFWRule(
		inventory,
		resource,
		comment,
	)
	if err != nil {
		return fmt.Errorf("verify added UFW rule: %w", err)
	}

	if !owned {
		return errors.New(
			"UFW did not expose the expected GitGate-owned rule after addition",
		)
	}

	if err := f.ownership.Activate(ctx, record.ID); err != nil {
		return fmt.Errorf(
			"activate UFW ownership record: %w",
			err,
		)
	}

	return nil
}

// Deny removes only a rule proven to belong to GitGate.
func (f *UFWManagedFirewall) Deny(
	ctx context.Context,
	resource domain.Resource,
) error {
	if err := f.validate(ctx, resource); err != nil {
		return err
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	records, err := f.ownership.Load(ctx)
	if err != nil {
		return fmt.Errorf("load UFW ownership registry: %w", err)
	}

	var record *UFWOwnershipRecord

	for i := range records {
		if records[i].Resource != resource {
			continue
		}

		if record != nil {
			return errors.New(
				"multiple UFW ownership records exist for the resource",
			)
		}

		copy := records[i]
		record = &copy
	}

	if record == nil {
		return nil
	}

	if record.State != UFWOwnershipActive {
		return fmt.Errorf(
			"cannot remove UFW rule with ownership state %q",
			record.State,
		)
	}

	comment, err := record.Comment()
	if err != nil {
		return err
	}

	inventory, err := f.inventory.Inspect(ctx)
	if err != nil {
		return fmt.Errorf("inspect UFW before deletion: %w", err)
	}

	owned, err := inspectOwnedUFWRule(
		inventory,
		resource,
		comment,
	)
	if err != nil {
		return err
	}

	if owned {
		args := buildUFWRuleArgs("allow", resource, comment)
		args = append([]string{"--force", "delete"}, args...)

		if err := f.run(ctx, args...); err != nil {
			return fmt.Errorf("delete GitGate UFW rule: %w", err)
		}

		inventory, err = f.inventory.Inspect(ctx)
		if err != nil {
			return fmt.Errorf("verify deleted UFW rule: %w", err)
		}

		stillOwned, err := inspectOwnedUFWRule(
			inventory,
			resource,
			comment,
		)
		if err != nil {
			return fmt.Errorf("verify deleted UFW rule: %w", err)
		}

		if stillOwned {
			return errors.New(
				"GitGate-owned UFW rule still exists after deletion",
			)
		}
	}

	if err := f.ownership.Remove(ctx, record.ID); err != nil {
		return fmt.Errorf(
			"remove UFW ownership record: %w",
			err,
		)
	}

	return nil
}

func (f *UFWManagedFirewall) validate(
	ctx context.Context,
	resource domain.Resource,
) error {
	if f == nil || f.inventory == nil || f.ownership == nil {
		return errors.New("UFW managed firewall is not initialized")
	}

	if ctx == nil {
		return errors.New("context is required")
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if strings.TrimSpace(resource.ServerID) == "" {
		return errors.New("server ID is required")
	}

	if !validUFWResource(resource) {
		return errors.New("invalid UFW resource")
	}

	return nil
}

func (f *UFWManagedFirewall) run(
	ctx context.Context,
	args ...string,
) error {
	output, err := f.inventory.runner.Run(ctx, args...)
	if err == nil {
		return nil
	}

	details := strings.TrimSpace(string(output))
	if details == "" {
		return err
	}

	return fmt.Errorf("%w: %s", err, details)
}

func buildUFWRuleArgs(
	operation string,
	resource domain.Resource,
	comment string,
) []string {
	source := resource.SourceIP.Unmap().String()

	args := []string{
		operation,
		"in",
		"proto",
		string(resource.Protocol),
		"from",
		source,
		"to",
		"any",
		"port",
		strconv.Itoa(int(resource.DestinationPort)),
		"comment",
		comment,
	}

	return args
}

// inspectOwnedUFWRule verifies both the ownership marker and the complete
// rule definition. Any other rule affecting the resource is a conflict.
func inspectOwnedUFWRule(
	inventory UFWInventory,
	resource domain.Resource,
	comment string,
) (bool, error) {
	var markerRules []UFWRule
	var matchingRules []UFWRule

	for _, rule := range inventory.Rules {
		if comment != "" && rule.Comment == comment {
			markerRules = append(markerRules, rule)
		}

		if rule.ClassifyResource(resource) != UFWResourceNoMatch {
			matchingRules = append(matchingRules, rule)
		}
	}

	if len(markerRules) > 1 {
		return false, errors.New(
			"multiple UFW rules contain the same ownership marker",
		)
	}

	if len(markerRules) == 1 {
		if !markerRules[0].IsGitGateOwnedBy(
			UFWOwnershipRecord{
				ID:       strings.TrimPrefix(comment, ufwOwnershipCommentPrefix),
				Resource: resource,
				State:    UFWOwnershipActive,
			},
		) {
			return false, errors.New(
				"UFW ownership marker exists on a rule with different parameters",
			)
		}
	}

	if len(matchingRules) > 1 {
		return false, errors.New(
			"multiple UFW rules affect the requested resource",
		)
	}

	if len(markerRules) == 1 && len(matchingRules) != 1 {
		return false, errors.New(
			"ownership marker does not identify a unique matching UFW rule",
		)
	}

	if len(markerRules) == 0 && len(matchingRules) != 0 {
		return false, errors.New(
			"an existing UFW rule conflicts with the requested resource",
		)
	}

	return len(markerRules) == 1, nil
}
