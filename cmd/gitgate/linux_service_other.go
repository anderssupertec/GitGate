//go:build !linux

package main

import (
	"context"
	"fmt"
)

func runLinuxService(
	name string,
	_ func(context.Context) error,
) error {
	return fmt.Errorf(
		"Linux service %q is supported only on Linux",
		name,
	)
}

func runLinuxHealthService(
	_ context.Context,
	_ string,
) error {
	return fmt.Errorf("Linux GitGateHealth is supported only on Linux")
}
