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
	"github.com/anderssupertec/GitGate/internal/repository"
	"github.com/anderssupertec/GitGate/internal/state"
)

type Poller struct {
	Client       repository.Reader
	Store        state.StateStore
	Firewall     firewall.Firewall
	ServerID     string
	GlobalMaxTTL time.Duration

	mu sync.Mutex
}

func (p *Poller) PollOnce(ctx context.Context, now time.Time) error {
	if p == nil {
		return errors.New("poller is required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Client == nil {
		return errors.New("repository reader is required")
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
	if p.ServerID == "" {
		return errors.New("local server ID is required")
	}
	if p.GlobalMaxTTL <= 0 {
		return errors.New("global maximum TTL must be greater than zero")
	}

	snapshot, err := p.Client.BeginSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("begin repository snapshot: %w", err)
	}
	if snapshot == nil {
		return errors.New("begin repository snapshot: reader returned nil snapshot")
	}

	servers, err := snapshot.LoadServers(ctx)
	if err != nil {
		return fmt.Errorf("load server inventory: %w", err)
	}

	if err := access.ValidateInventory(servers); err != nil {
		return fmt.Errorf("validate server inventory: %w", err)
	}

	var localServer domain.Server
	localServerFound := false

	for _, server := range servers {
		if server.ID == p.ServerID {
			localServer = server
			localServerFound = true
			break
		}
	}

	if !localServerFound {
		return fmt.Errorf("local server %q was not found in inventory", p.ServerID)
	}

	if localServer.Status == domain.ServerStatusDisabled {
		if err := RevokeServerGrants(
			ctx,
			p.Store,
			p.Firewall,
			p.ServerID,
		); err != nil {
			return fmt.Errorf("revoke grants for disabled server: %w", err)
		}

		return nil
	}

	if localServer.Status != domain.ServerStatusActive {
		return fmt.Errorf(
			"local server %q has unsupported status %q",
			p.ServerID,
			localServer.Status,
		)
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
			resolved, err := access.ResolveTargets(event.Targets, servers)
			if err != nil {
				return fmt.Errorf(
					"resolve targets for event %q from %q: %w",
					event.ID,
					userFile,
					err,
				)
			}

			targetsLocalServer := false
			for _, server := range resolved {
				if server.ID == localServer.ID {
					targetsLocalServer = true
					break
				}
			}

			if !targetsLocalServer {
				continue
			}

			identity := domain.EventIdentity{
				UserFile: userFile,
				EventID:  event.ID,
			}

			_, err = AcceptAndStoreGrantWithMaxTTL(
				ctx,
				p.Store,
				identity,
				event,
				[]domain.Server{localServer},
				now,
				p.GlobalMaxTTL,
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
