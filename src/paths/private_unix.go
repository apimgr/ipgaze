//go:build !windows

package paths

import (
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

// EnforcePrivate repairs every configured private tree before configuration is read.
func EnforcePrivate(configDir, dataDir string) error {
	if isElevated() {
		for _, appPath := range []string{configDir, dataDir} {
			for _, systemRoot := range []string{"/etc", "/var/lib", "/var/db", "/usr/local/etc"} {
				if err := repairSystemOrgDirectory(appPath, systemRoot); err != nil {
					return err
				}
			}
		}
	}
	privatePaths := []string{
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "assets"), filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	}
	privatePaths = append(privatePaths, PrivateSubdirectories(dataDir)...)
	for _, path := range privatePaths {
		if err := enforcePrivatePath(path); err != nil {
			return err
		}
	}
	return nil
}

func repairSystemOrgDirectory(appPath, systemRoot string) error {
	orgDir := filepath.Dir(appPath)
	if filepath.Dir(orgDir) != systemRoot || filepath.Base(orgDir) != OrgName {
		return nil
	}
	if err := ensureDirWithMode(orgDir, 0o755, false); err != nil {
		return fmt.Errorf("repair system application parent %s: %w", orgDir, err)
	}
	return nil
}

// SecurePrivateFile applies private file permissions to a newly created file.
func SecurePrivateFile(path string) error {
	return chmodPrivate(path, 0o600)
}

func enforcePrivatePath(path string) error {
	target, exists, err, first := resolveOwnedPathOnce(path)
	if err != nil {
		return fmt.Errorf("resolve private path %s: %w", path, err)
	}
	if !exists {
		if filepath.Ext(path) == ".yml" {
			return nil
		}
		if err := os.MkdirAll(target, 0o700); err != nil {
			return fmt.Errorf("create private path target %s: %w", path, err)
		}
		log.Printf("INFO: created private path %s (mode 0700)", path)
	}
	if first && filepath.Clean(target) != filepath.Clean(path) {
		log.Printf("INFO: resolved private path %s -> %s", path, target)
	}
	info, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("inspect private path target %s: %w", path, err)
	}
	if info.IsDir() {
		err = filepath.WalkDir(target, func(current string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			mode := fs.FileMode(0o600)
			if entry.IsDir() {
				mode = 0o700
			}
			if err := chmodPrivate(current, mode); err != nil {
				return fmt.Errorf("secure private path %s: %w", current, err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("enforce private directory %s: %w", target, err)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private path %s is not a regular file", path)
	}
	if err := chmodPrivate(path, 0o600); err != nil {
		return fmt.Errorf("secure private file %s: %w", path, err)
	}
	return nil
}

func chmodPrivate(path string, mode fs.FileMode) error {
	if err := os.Chmod(path, mode); err == nil {
		return nil
	} else {
		info, statErr := os.Lstat(path)
		if statErr == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o077 == 0 {
			warnPrivatePathOnce(path, "permissions could not be repaired; using the existing private mode")
			return nil
		}
		return err
	}
}
