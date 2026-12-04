//go:build windows

package paths

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// EnforcePrivate applies protected service ACLs to private trees in system mode.
func EnforcePrivate(configDir, dataDir string) error {
	if !StartedElevated() {
		return nil
	}
	for _, path := range []string{
		filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"),
		filepath.Join(configDir, "yaml.d"), filepath.Join(configDir, "assets"),
		filepath.Join(configDir, "ssl"), filepath.Join(configDir, "tor"), filepath.Join(configDir, "i2p"),
		filepath.Join(dataDir, "security"), filepath.Join(dataDir, "tor"),
	} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			if filepath.Ext(path) == ".yml" {
				continue
			}
			if err := os.MkdirAll(path, 0o700); err != nil {
				return fmt.Errorf("create private path %s: %w", path, err)
			}
			info, err = os.Lstat(path)
		}
		if err != nil {
			return fmt.Errorf("inspect private path %s: %w", path, err)
		}
		args := []string{path, "/inheritance:r", "/grant:r"}
		if info.IsDir() {
			args = append(args, "NT SERVICE\\ipgaze:(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F", "/T")
		} else {
			args = append(args, "NT SERVICE\\ipgaze:F", "NT AUTHORITY\\SYSTEM:F", "BUILTIN\\Administrators:F")
		}
		cmd := exec.Command("icacls", args...)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("secure private path %s with icacls: %w: %s", path, err, output)
		}
	}
	return nil
}
