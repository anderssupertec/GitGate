package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/anderssupertec/GitGate/internal/access"
	"github.com/anderssupertec/GitGate/internal/domain"
	"github.com/anderssupertec/GitGate/internal/firewall"
	"github.com/anderssupertec/GitGate/internal/github"
	"github.com/anderssupertec/GitGate/internal/state"
)

// Poller synchronizes GitHub access events with the local grant ledger
// and firewall state.
type Poller struct {
	Client   github.Client
	Store    state.StateStore
	Firewall firewall.Firewall

	mu sync.Mutex
}

// PollOnce performs one complete synchronization cycle.
// All GitHub reads in one cycle use the same immutable commit snapshot.
// Concurrent calls on the same Poller are serialized.
func (p *Poller) PollOnce(ctx context.Context, now time.Time) error {
	if p == nil {
		return errors.New("poller is required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Client == nil {
		return errors.New("GitHub client is required")
	}
	if p.Store == nil {
		return errors.New("state store is required")
	}
	if p.Firewall == nil {
		return errors.New("firewall is required")
	}
	if now.IsZero() {
		return errors.New("poll time is required")
	}

	snapshot, err := p.Client.BeginSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("begin GitHub snapshot: %w", err)
	}
	if snapshot == nil {
		return errors.New("begin GitHub snapshot: client returned nil snapshot")
	}

	servers, err := snapshot.LoadServers(ctx)
	if err != nil {
		return fmt.Errorf("load server inventory: %w", err)
	}

	files, err := snapshot.ListAccessFiles(ctx)
	if err != nil {
		return fmt.Errorf("list access files: %w", err)
	}

	for _, userFile := range files {
		events, err := snapshot.LoadAccessEvents(ctx, userFile)
		if err != nil {
			return fmt.Errorf("load access events from %q: %w", userFile, err)
		}

		for _, event := range events {
			identity := domain.EventIdentity{
				UserFile: userFile,
				EventID:  event.ID,
			}

			_, err := AcceptAndStoreGrant(
				ctx,
				p.Store,
				identity,
				event,
				servers,
				now,
			)
			if err != nil {
				if errors.Is(err, access.ErrDuplicateGrant) {
					continue
				}

				return fmt.Errorf(
					"accept event %q from %q: %w",
					event.ID,
					userFile,
					err,
				)
			}
		}
	}

	if err := ReconcileGrants(ctx, p.Store, p.Firewall, now); err != nil {
		return fmt.Errorf("reconcile grants: %w", err)
	}

	return nil
}
