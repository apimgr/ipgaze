package svcmgr

import (
	"fmt"
	"strings"
)

func stopRunningService(status SystemServiceStatusInfo, stop func() error) error {
	if status.State != "running" {
		return nil
	}
	if stop == nil {
		return fmt.Errorf("running service stop operation is unavailable")
	}
	return stop()
}

func stopAndDisableSystemdUser(name string, run func(...string) ([]byte, error)) error {
	return stopAndDisableSystemdService(name, true, run)
}

func stopAndDisableSystemdService(name string, user bool, run func(...string) ([]byte, error)) error {
	if strings.TrimSpace(name) == "" || run == nil {
		return fmt.Errorf("systemd service identity is unavailable")
	}
	unit := name + ".service"
	args := []string(nil)
	if user {
		args = append(args, "--user")
	}
	output, err := run(append(append([]string(nil), args...), "show", "--property=LoadState", "--value", unit)...)
	if err != nil {
		return fmt.Errorf("inspect service before uninstall: %w: %s", err, strings.TrimSpace(string(output)))
	}
	state := strings.TrimSpace(string(output))
	if state == "" || state == "not-found" {
		return nil
	}
	output, err = run(append(append([]string(nil), args...), "disable", "--now", unit)...)
	if err != nil {
		return fmt.Errorf("stop and disable service: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
