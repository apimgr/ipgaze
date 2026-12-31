//go:build !linux && !darwin && !freebsd && !windows

package run

import (
	"fmt"
	"path/filepath"
)

// diskFreeAndUsedPercent is unavailable on this platform; backup creation
// backup disk-space pre-check degrades gracefully and never blocks backups.
func diskFreeAndUsedPercent(path string) (freeBytes uint64, usedPercent int, err error) {
	return 0, 0, fmt.Errorf("disk space check unsupported on this platform")
}

func diskVolumeCapacity(path string) (uint64, error) {
	return 0, fmt.Errorf("disk capacity check unsupported on this platform")
}

func diskVolumeID(path string) (string, error) {
	if volume := filepath.VolumeName(path); volume != "" {
		return volume, nil
	}
	return filepath.Clean(path), nil
}
