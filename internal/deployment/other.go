//go:build !linux && !windows

package deployment

import "errors"

const (
	BinaryPath     = "/usr/local/bin/gitgate"
	ConfigPath     = "/etc/gitgate/gitgate.yaml"
	MainUnitPath   = "/etc/systemd/system/gitgate.service"
	HealthUnitPath = "/etc/systemd/system/gitgate-health.service"
)

func Install() error {
	return errors.New("GitGate automated deployment is supported only on Linux and Windows")
}
