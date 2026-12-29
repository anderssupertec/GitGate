//go:build windows

package deployment

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	BinaryPath = `C:\Program Files\GitGate\gitgate.exe`
	ConfigPath = `C:\ProgramData\GitGate\gitgate.yaml`

	DataDirectory        = `C:\ProgramData\GitGate\data`
	CredentialsDirectory = `C:\ProgramData\GitGate\credentials`

	MainServiceName   = "GitGate"
	HealthServiceName = "GitGateHealth"
)

const windowsServiceTimeout = 30 * time.Second

// Install installs GitGate and registers and starts both Windows services.
// The caller must run with administrative privileges.
func Install() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	if _, err := os.Stat(ConfigPath); err != nil {
		return fmt.Errorf("GitGate configuration is not available at %s: %w", ConfigPath, err)
	}

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate GitGate executable: %w", err)
	}

	for _, name := range []string{MainServiceName, HealthServiceName} {
		if err := stopExistingService(manager, name); err != nil {
			return err
		}
	}

	if err := createRuntimeDirectories(); err != nil {
		return err
	}

	if err := installExecutable(executable, BinaryPath); err != nil {
		return err
	}

	if err := installWindowsService(
		manager,
		MainServiceName,
		"GitGate Repository-Driven Firewall Manager",
		"service",
	); err != nil {
		return err
	}

	if err := installWindowsService(
		manager,
		HealthServiceName,
		"GitGate Independent Health Monitor",
		"health-service",
	); err != nil {
		return err
	}

	if err := startWindowsService(manager, MainServiceName); err != nil {
		return err
	}

	if err := startWindowsService(manager, HealthServiceName); err != nil {
		return err
	}

	return nil
}

func createRuntimeDirectories() error {
	for _, path := range []string{
		filepath.Dir(BinaryPath),
		filepath.Dir(ConfigPath),
		DataDirectory,
		CredentialsDirectory,
	} {
		if err := os.MkdirAll(path, 0755); err != nil {
			return fmt.Errorf("create GitGate directory %s: %w", path, err)
		}
	}

	return nil
}

func installExecutable(source, destination string) error {
	sourceInfo, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("inspect GitGate executable: %w", err)
	}
	if !sourceInfo.Mode().IsRegular() {
		return errors.New("GitGate executable is not a regular file")
	}

	sourceAbsolute, err := filepath.Abs(source)
	if err != nil {
		return fmt.Errorf("resolve source executable path: %w", err)
	}

	destinationAbsolute, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve destination executable path: %w", err)
	}

	if strings.EqualFold(sourceAbsolute, destinationAbsolute) {
		return nil
	}

	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open GitGate executable: %w", err)
	}
	defer input.Close()

	directory := filepath.Dir(destination)
	if err := os.MkdirAll(directory, 0755); err != nil {
		return fmt.Errorf("create GitGate binary directory: %w", err)
	}

	temp, err := os.CreateTemp(directory, ".gitgate-*.exe")
	if err != nil {
		return fmt.Errorf("create temporary GitGate executable: %w", err)
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := io.Copy(temp, input); err != nil {
		_ = temp.Close()
		return fmt.Errorf("copy GitGate executable: %w", err)
	}

	if err := temp.Chmod(0755); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set GitGate executable permissions: %w", err)
	}

	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync GitGate executable: %w", err)
	}

	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary GitGate executable: %w", err)
	}

	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return fmt.Errorf("encode temporary executable path: %w", err)
	}

	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return fmt.Errorf("encode destination executable path: %w", err)
	}

	err = windows.MoveFileEx(
		from,
		to,
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH,
	)
	if err != nil {
		return fmt.Errorf("install GitGate executable: %w", err)
	}

	return nil
}

func windowsServiceConfig(
	name string,
	displayName string,
	command string,
) mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        windows.SERVICE_AUTO_START,
		ErrorControl:     windows.SERVICE_ERROR_NORMAL,
		BinaryPathName:   fmt.Sprintf(`"%s" %s --config "%s"`, BinaryPath, command, ConfigPath),
		ServiceStartName: "LocalSystem",
		DisplayName:      displayName,
	}
}

func installWindowsService(
	manager *mgr.Mgr,
	name string,
	displayName string,
	command string,
) error {
	cfg := windowsServiceConfig(name, displayName, command)

	service, err := manager.OpenService(name)
	if err == nil {
		defer service.Close()

		if err := service.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update %s service configuration: %w", name, err)
		}

		return nil
	}

	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("open %s service: %w", name, err)
	}

	service, err = manager.CreateService(
		name,
		BinaryPath,
		cfg,
		command,
		"--config",
		ConfigPath,
	)
	if err != nil {
		return fmt.Errorf("create %s service: %w", name, err)
	}
	defer service.Close()

	return nil
}

func stopExistingService(manager *mgr.Mgr, name string) error {
	service, err := manager.OpenService(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}

		return fmt.Errorf("open existing %s service: %w", name, err)
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query %s service: %w", name, err)
	}

	switch status.State {
	case svc.Stopped:
		return nil

	case svc.StopPending:
		return waitForWindowsServiceState(service, name, svc.Stopped)

	case svc.Running, svc.StartPending:
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop %s service: %w", name, err)
		}

		return waitForWindowsServiceState(service, name, svc.Stopped)

	default:
		return fmt.Errorf(
			"%s service is in unexpected state %d",
			name,
			status.State,
		)
	}
}

func startWindowsService(manager *mgr.Mgr, name string) error {
	service, err := manager.OpenService(name)
	if err != nil {
		return fmt.Errorf("open %s service: %w", name, err)
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query %s service: %w", name, err)
	}

	if status.State == svc.Running {
		return nil
	}

	if status.State != svc.Stopped {
		if err := waitForWindowsServiceState(service, name, svc.Stopped); err != nil {
			return err
		}
	}

	if err := service.Start(); err != nil {
		return fmt.Errorf("start %s service: %w", name, err)
	}

	return waitForWindowsServiceState(service, name, svc.Running)
}

func waitForWindowsServiceState(
	service *mgr.Service,
	name string,
	target svc.State,
) error {
	deadline := time.NewTimer(windowsServiceTimeout)
	defer deadline.Stop()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query %s service state: %w", name, err)
		}

		if status.State == target {
			return nil
		}

		select {
		case <-deadline.C:
			return fmt.Errorf(
				"timed out waiting for %s service state %d; current state is %d",
				name,
				target,
				status.State,
			)

		case <-ticker.C:
		}
	}
}
