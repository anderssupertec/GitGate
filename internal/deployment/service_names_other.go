//go:build !linux && !windows

package deployment

const (
	MainServiceName   = "gitgate.service"
	HealthServiceName = "gitgate-health.service"
)
