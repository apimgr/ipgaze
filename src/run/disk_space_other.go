//go:build !linux && !darwin && !freebsd

package run

import (
	"fmt"
	"path/filepath"
)

// diskFreeAndUsedPercent is unavailable on this platform (e.g. windows); the
// backup disk-space pre-check degrades gracefully and never blocks backups.
func diskFreeAndUsedPercent(path string) (freeBytes uint64, usedPercent int, err error) {
	return 0, 0, fmt.Errorf("disk space check unsupported on this platform")
}

func diskVolumeID(path string) (string, error) {
	if volume := filepath.VolumeName(path); volume != "" {
		return volume, nil
	}
	return filepath.Clean(path), nil
}
