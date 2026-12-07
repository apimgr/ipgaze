//go:build windows
// +build windows

package updater

import (
	"fmt"
	"os/exec"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceTransitionTimeout = 60 * time.Second

// restartService stops and starts the ipgaze Windows service through the SCM.
func restartService() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService("ipgaze")
	if err != nil {
		return fmt.Errorf("open ipgaze Windows service: %w", err)
	}
	defer service.Close()

	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query ipgaze Windows service: %w", err)
	}
	if status.State != svc.Stopped {
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop ipgaze Windows service: %w", err)
		}
		if err := waitForWindowsServiceState(service.Query, svc.Stopped); err != nil {
			return fmt.Errorf("wait for ipgaze Windows service to stop: %w", err)
		}
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start ipgaze Windows service: %w", err)
	}
	if err := waitForWindowsServiceState(service.Query, svc.Running); err != nil {
		return fmt.Errorf("wait for ipgaze Windows service to start: %w", err)
	}
	return nil
}

func waitForWindowsServiceState(query func() (svc.Status, error), target svc.State) error {
	deadline := time.Now().Add(windowsServiceTransitionTimeout)
	for {
		status, err := query()
		if err != nil {
			return err
		}
		if status.State == target {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service did not reach state %d before timeout", target)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func restartServiceDeferred(bool) error {
	cmd := exec.Command("cmd.exe", "/C", "sc.exe stop ipgaze && timeout /t 2 /nobreak >NUL && sc.exe start ipgaze")
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
