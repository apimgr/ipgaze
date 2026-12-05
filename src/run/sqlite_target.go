package run

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func repairSQLiteTarget(path string, systemMode bool, uid, gid int) error {
	dirMode, fileMode := os.FileMode(0o700), os.FileMode(0o600)
	if systemMode {
		dirMode, fileMode = 0o755, 0o644
	}
	return repairSQLiteTargetModes(path, systemMode, uid, gid, dirMode, fileMode)
}

func repairSQLiteTargetModes(path string, systemMode bool, uid, gid int, dirMode, fileMode os.FileMode) error {
	if path == "" {
		return nil
	}
	targetDir := filepath.Dir(path)
	if err := os.MkdirAll(targetDir, dirMode); err != nil {
		return fmt.Errorf("create target directory: %w", err)
	}
	var repairErrs []error
	if systemMode && uid >= 0 && gid >= 0 {
		if err := chownDirectory(targetDir, uid, gid); err != nil {
			repairErrs = append(repairErrs, fmt.Errorf("set target directory ownership: %w", err))
		}
	}
	if info, err := os.Stat(targetDir); err != nil {
		repairErrs = append(repairErrs, fmt.Errorf("inspect target directory: %w", err))
	} else if info.Mode().Perm() != dirMode {
		if err := os.Chmod(targetDir, dirMode); err != nil {
			repairErrs = append(repairErrs, fmt.Errorf("set target directory mode: %w", err))
		} else {
			log.Printf("INFO: repaired SQLite target directory mode %s from %#o to %#o", targetDir, info.Mode().Perm(), dirMode)
		}
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			repairErrs = append(repairErrs, fmt.Errorf("resolved target is still a symlink"))
		} else {
			if systemMode && uid >= 0 && gid >= 0 {
				if err := chownRecursive(path, uid, gid); err != nil {
					repairErrs = append(repairErrs, fmt.Errorf("set target file ownership: %w", err))
				}
			}
			if info.Mode().Perm() != fileMode {
				if err := os.Chmod(path, fileMode); err != nil {
					repairErrs = append(repairErrs, fmt.Errorf("set target file mode: %w", err))
				} else {
					log.Printf("INFO: repaired SQLite target file mode %s from %#o to %#o", path, info.Mode().Perm(), fileMode)
				}
			}
		}
	} else if !os.IsNotExist(err) {
		repairErrs = append(repairErrs, fmt.Errorf("inspect target file: %w", err))
	}
	return errors.Join(repairErrs...)
}
