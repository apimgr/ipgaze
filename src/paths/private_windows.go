//go:build windows

package paths

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

// EnforcePrivate applies protected service ACLs to private trees in system mode.
func EnforcePrivate(configDir, dataDir string) error {
	if !StartedElevated() {
		return nil
	}
	privatePaths := windowsPrivatePaths(configDir, dataDir)
	for _, path := range privatePaths {
		target, exists, err, first := resolveOwnedPathOnce(path)
		if err != nil {
			return fmt.Errorf("resolve private path %s: %w", path, err)
		}
		if !exists {
			if filepath.Ext(path) == ".yml" {
				continue
			}
			if err := os.MkdirAll(target, 0o700); err != nil {
				return fmt.Errorf("create private path target %s: %w", path, err)
			}
			log.Printf("INFO: created private path %s (mode 0700)", path)
			exists = true
		}
		if !exists {
			return fmt.Errorf("private path target %s was not created", path)
		}
		if first && filepath.Clean(target) != filepath.Clean(path) {
			log.Printf("INFO: resolved private path %s -> %s", path, target)
		}
		info, err := os.Stat(target)
		if err != nil {
			return fmt.Errorf("inspect private path target %s: %w", path, err)
		}
		if info.IsDir() {
			if err := filepath.WalkDir(target, func(current string, entry os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return nil
				}
				if err := secureWindowsPrivateACL(current, entry.IsDir()); err != nil {
					return err
				}
				return nil
			}); err != nil {
				return fmt.Errorf("enforce private directory %s: %w", target, err)
			}
		} else if err := secureWindowsPrivateACL(target, false); err != nil {
			return err
		}
	}
	return nil
}

func windowsPrivatePaths(configDir, dataDir string) []string {
	privatePaths := []string{
		filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"),
		filepath.Join(configDir, "server.d"), filepath.Join(configDir, "ssl"),
		filepath.Join(configDir, "tor"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "assets"), filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "update"),
	}
	return append(privatePaths, PrivateSubdirectories(dataDir)...)
}

// SecurePrivateFile protects a newly created private file before it receives
// sensitive contents.
func SecurePrivateFile(path string) error {
	if !StartedElevated() {
		return nil
	}
	return secureWindowsPrivateACL(path, false)
}

func secureWindowsPrivateACL(path string, isDir bool) error {
	args := windowsPrivateACLArgs(path, isDir)
	cmd := exec.Command("icacls", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("secure private path %s with icacls: %w: %s", path, err, output)
	}
	return nil
}

func windowsPrivateACLArgs(path string, isDir bool) []string {
	args := []string{path, "/reset", "/inheritance:r", "/grant:r"}
	if isDir {
		args = append(args, "NT SERVICE\\"+internalName+":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F")
	} else {
		args = append(args, "NT SERVICE\\"+internalName+":F", "NT AUTHORITY\\SYSTEM:F", "BUILTIN\\Administrators:F")
	}
	return args
}
