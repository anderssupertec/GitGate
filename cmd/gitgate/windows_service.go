//go:build windows

package main

import (
	"context"
	"fmt"
	"log"

	"golang.org/x/sys/windows/svc"
)

type windowsServiceHandler struct {
	run func(context.Context) error
}

func runWindowsService(
	name string,
	run func(context.Context) error,
) error {
	if name == "" {
		return fmt.Errorf("Windows service name is required")
	}

	if run == nil {
		return fmt.Errorf("Windows service runner is required")
	}

	return svc.Run(name, &windowsServiceHandler{run: run})
}

func (h *windowsServiceHandler) Execute(
	_ []string,
	requests <-chan svc.ChangeRequest,
	statuses chan<- svc.Status,
) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)

	go func() {
		done <- h.run(ctx)
	}()

	statuses <- svc.Status{
		State:      svc.StartPending,
		WaitHint:   10000,
		CheckPoint: 1,
	}

	statuses <- svc.Status{
		State:   svc.Running,
		Accepts: svc.AcceptStop | svc.AcceptShutdown,
	}

	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("Windows service workload failed: %v", err)
				return false, 1
			}

			return false, 0

		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- svc.Status{
					State:   svc.Running,
					Accepts: svc.AcceptStop | svc.AcceptShutdown,
				}

			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{
					State:    svc.StopPending,
					WaitHint: 15000,
				}

				cancel()

				if err := <-done; err != nil {
					log.Printf("Windows service stopped with error: %v", err)
					return false, 1
				}

				return false, 0

			default:
				log.Printf(
					"Unsupported Windows service control request: %d",
					request.Cmd,
				)
			}
		}
	}
}
