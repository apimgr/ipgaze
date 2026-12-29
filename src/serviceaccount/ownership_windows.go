//go:build windows

package serviceaccount

import (
	"fmt"
	"os"
)

func validateRootDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect service account marker directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("service account marker directory is not a directory")
	}
	return nil
}

func validateRootFile(info os.FileInfo) error {
	return nil
}

func syncDirectory(string) error { return nil }
