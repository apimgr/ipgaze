//go:build !windows

package paths

import (
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var modeRepairWarnings sync.Map

// RepairModes applies the startup mode policy to each app-owned tree without
// following nested symlinks or walking backup contents.
func RepairModes(dirs Directories, systemMode bool) error {
	generalMode := fs.FileMode(0o700)
	fileMode := fs.FileMode(0o600)
	if systemMode {
		generalMode = 0o755
		fileMode = 0o644
	}
	privateDirectories := []string{
		filepath.Join(dirs.Config, "server.d"), filepath.Join(dirs.Config, "ssl"),
		filepath.Join(dirs.Config, "tor"), filepath.Join(dirs.Config, "i2p"),
		filepath.Join(dirs.Data, "assets"), filepath.Join(dirs.Data, "security"),
		filepath.Join(dirs.Data, "tor"),
	}
	privateDirectories = append(privateDirectories, PrivateSubdirectories(dirs.Data)...)
	privateFiles := map[string]struct{}{
		filepath.Clean(filepath.Join(dirs.Config, "server.yml")):  {},
		filepath.Clean(filepath.Join(dirs.Config, "secrets.yml")): {},
	}
	roots := []string{dirs.Config, dirs.Data, dirs.Cache, dirs.DB}
	if dirs.PID != "" {
		roots = append(roots, filepath.Dir(dirs.PID))
	}
	visited := make(map[string]struct{})
	for _, root := range roots {
		if root == "" {
			continue
		}
		root = filepath.Clean(root)
		if _, ok := visited[root]; ok {
			continue
		}
		visited[root] = struct{}{}
		if _, err := os.Lstat(root); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("inspect app path %s: %w", root, err)
		}
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return fmt.Errorf("walk app path %s: %w", path, walkErr)
			}
			path = filepath.Clean(path)
			_, privateFile := privateFiles[path]
			if isPathWithin(path, dirs.Backup) || isPathWithin(path, dirs.Logs) || privateFile || isPrivateTreePath(path, privateDirectories) {
				if entry.IsDir() && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return fmt.Errorf("inspect app path %s: %w", path, err)
			}
			var wanted fs.FileMode
			switch {
			case info.IsDir():
				wanted = generalMode
			case info.Mode().IsRegular():
				wanted = fileMode
			default:
				return nil
			}
			oldMode := conventionalFileMode(info.Mode())
			if oldMode == wanted {
				return nil
			}
			if err := os.Chmod(path, wanted); err != nil {
				if info.Mode().Perm()&0o022 == 0 {
					if _, loaded := modeRepairWarnings.LoadOrStore(path, struct{}{}); !loaded {
						log.Printf("WARN: could not repair safe app path mode %s (%#o -> %#o): %v", path, oldMode, wanted, err)
					}
					return nil
				}
				return fmt.Errorf("repair unsafe app path mode %s (%#o -> %#o): %w", path, oldMode, wanted, err)
			}
			log.Printf("INFO: repaired app path mode %s (%#o -> %#o)", path, oldMode, wanted)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func isPrivateTreePath(path string, privateDirectories []string) bool {
	for _, private := range privateDirectories {
		if isPathWithin(path, private) {
			return true
		}
	}
	return false
}

func isPathWithin(path, parent string) bool {
	if parent == "" {
		return false
	}
	relative, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(path))
	return err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))))
}

func conventionalFileMode(mode fs.FileMode) fs.FileMode {
	result := mode.Perm()
	if mode&os.ModeSetuid != 0 {
		result |= 0o4000
	}
	if mode&os.ModeSetgid != 0 {
		result |= 0o2000
	}
	if mode&os.ModeSticky != 0 {
		result |= 0o1000
	}
	return result
}
