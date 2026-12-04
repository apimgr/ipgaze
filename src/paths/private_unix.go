//go:build !windows

package paths

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// EnforcePrivate repairs every configured private tree before configuration is read.
func EnforcePrivate(configDir, dataDir string) error {
	for _, path := range []string{
		filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"),
		filepath.Join(configDir, "yaml.d"), filepath.Join(configDir, "assets"),
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	} {
		if err := enforcePrivatePath(path); err != nil {
			return err
		}
	}
	return nil
}

func enforcePrivatePath(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if filepath.Ext(path) == ".yml" {
			return nil
		}
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create private path %s: %w", path, err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("inspect private path %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private path %s is a symlink", path)
	}
	if info.IsDir() {
		err = filepath.WalkDir(path, func(current string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			mode := fs.FileMode(0o600)
			if entry.IsDir() {
				mode = 0o700
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("private path %s contains a symlink", current)
			}
			if err := chmodPrivate(current, mode); err != nil {
				return fmt.Errorf("secure private path %s: %w", current, err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("enforce private directory %s: %w", path, err)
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
			return nil
		}
		return err
	}
}
