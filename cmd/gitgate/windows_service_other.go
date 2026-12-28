//go:build !windows

package main

import (
	"context"
	"fmt"
)

func runWindowsService(
	name string,
	_ func(context.Context) error,
) error {
	return fmt.Errorf(
		"Windows service %q is supported only on Windows",
		name,
	)
}

func runWindowsHealthService(
	_ context.Context,
	_ string,
) error {
	return fmt.Errorf("GitGateHealth is supported only on Windows")
}
