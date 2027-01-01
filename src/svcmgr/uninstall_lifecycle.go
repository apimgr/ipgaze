package svcmgr

import "fmt"

func prepareServiceUninstall(status SystemServiceStatusInfo, stop, disable func() error) error {
	if !status.Installed {
		return nil
	}
	if status.State == "running" {
		if err := stop(); err != nil {
			return fmt.Errorf("stop running service: %w", err)
		}
	}
	if err := disable(); err != nil {
		return fmt.Errorf("disable service: %w", err)
	}
	return nil
}
