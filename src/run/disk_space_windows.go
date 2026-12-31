//go:build windows

package run

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func diskFreeAndUsedPercent(path string) (freeBytes uint64, usedPercent int, err error) {
	freeBytes, total, totalFree, err := windowsDiskSpace(path)
	if err != nil {
		return 0, 0, err
	}
	if total == 0 {
		return freeBytes, 0, nil
	}
	if totalFree > total {
		return 0, 0, fmt.Errorf("reported free disk space exceeds volume capacity")
	}
	used := total - totalFree
	return freeBytes, int(float64(used) * 100 / float64(total)), nil
}

func diskVolumeCapacity(path string) (uint64, error) {
	_, total, _, err := windowsDiskSpace(path)
	return total, err
}

func diskVolumeID(path string) (string, error) {
	if volume := filepath.VolumeName(path); volume != "" {
		return volume, nil
	}
	return filepath.Clean(path), nil
}

func windowsDiskSpace(path string) (available, total, totalFree uint64, err error) {
	directory, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("encode disk path: %w", err)
	}
	if err := windows.GetDiskFreeSpaceEx(directory, &available, &total, &totalFree); err != nil {
		return 0, 0, 0, fmt.Errorf("query disk space for %q: %w", path, err)
	}
	return available, total, totalFree, nil
}
