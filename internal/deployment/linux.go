//go:build linux

package deployment

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	BinaryPath     = "/usr/local/bin/gitgate"
	ConfigPath     = "/etc/gitgate/gitgate.yaml"
	MainUnitPath   = "/etc/systemd/system/gitgate.service"
	HealthUnitPath = "/etc/systemd/system/gitgate-health.service"
)

const mainUnit = `[Unit]
Description=GitGate Repository-Driven Firewall Manager
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/gitgate service --config /etc/gitgate/gitgate.yaml
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
KillSignal=SIGTERM

[Install]
WantedBy=multi-user.target
`

const healthUnit = `[Unit]
Description=GitGateHealth Independent Watchdog
Wants=network-online.target gitgate.service
After=network-online.target gitgate.service

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/gitgate health-service --config /etc/gitgate/gitgate.yaml
Restart=on-failure
RestartSec=5s
TimeoutStopSec=35s
KillSignal=SIGTERM

[Install]
WantedBy=multi-user.target
`

// Install installs the running executable and registers both systemd services.
func Install() error {
	if os.Geteuid() != 0 {
		return errors.New("Linux deployment installation requires root")
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemd is not available: %w", err)
	}

	if _, err := os.Stat(ConfigPath); err != nil {
		return fmt.Errorf("GitGate configuration is not available at %s: %w", ConfigPath, err)
	}

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate GitGate executable: %w", err)
	}

	if err := installExecutable(executable, BinaryPath); err != nil {
		return err
	}

	if err := installUnit(MainUnitPath, mainUnit); err != nil {
		return err
	}
	if err := installUnit(HealthUnitPath, healthUnit); err != nil {
		return err
	}

	if err := runSystemctl("daemon-reload"); err != nil {
		return err
	}
	if err := runSystemctl("enable", "--now", "gitgate.service"); err != nil {
		return err
	}
	if err := runSystemctl("enable", "--now", "gitgate-health.service"); err != nil {
		return err
	}

	return nil
}

func installExecutable(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open GitGate executable: %w", err)
	}
	defer input.Close()

	directory := filepath.Dir(destination)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create binary directory: %w", err)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-*")
	if err != nil {
		return fmt.Errorf("create temporary executable: %w", err)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := temp.ReadFrom(input); err != nil {
		_ = temp.Close()
		return fmt.Errorf("copy GitGate executable: %w", err)
	}
	if err := temp.Chmod(0755); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set executable permissions: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync executable: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close executable: %w", err)
	}
	if err := os.Rename(tempPath, destination); err != nil {
		return fmt.Errorf("install GitGate executable: %w", err)
	}

	return nil
}

func installUnit(path, content string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create systemd directory: %w", err)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-unit-*")
	if err != nil {
		return fmt.Errorf("create temporary systemd unit: %w", err)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := temp.WriteString(content); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if err := temp.Chmod(0644); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set systemd unit permissions: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync systemd unit: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close systemd unit: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("install systemd unit: %w", err)
	}

	return nil
}

func runSystemctl(args ...string) error {
	command := exec.Command("systemctl", args...)
	output, err := command.CombinedOutput()
	if err != nil {
		details := strings.TrimSpace(string(output))
		if details != "" {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, details)
		}
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
