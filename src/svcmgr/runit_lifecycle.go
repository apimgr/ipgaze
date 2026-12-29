package svcmgr

import (
	"fmt"
	"os"
	"path/filepath"
)

func runitServiceLinkPath() string {
	return filepath.Join(runitScanDirectory(), appName)
}

func disableRunitService(linkPath string, run func(...string) error) error {
	info, err := os.Lstat(linkPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect runit service link: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("runit service path %s is not a symlink", linkPath)
	}
	if err := run("down", linkPath); err != nil {
		return fmt.Errorf("stop runit service: %w", err)
	}
	if err := os.Remove(linkPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove runit service link: %w", err)
	}
	return nil
}
