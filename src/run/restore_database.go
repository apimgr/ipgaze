package run

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/apimgr/ipgaze/src/paths"
)

func restoreDatabaseDir(src, dst string) error {
	targetDir, err := paths.ResolveAppFile(dst)
	if err != nil {
		return fmt.Errorf("resolve database restore directory: %w", err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return fmt.Errorf("create database restore directory: %w", err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("read restored database directory: %w", err)
	}
	keep := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			keep[entry.Name()] = struct{}{}
		}
	}
	existing, err := os.ReadDir(targetDir)
	if err != nil {
		return fmt.Errorf("read target database directory: %w", err)
	}
	for _, entry := range existing {
		if _, ok := keep[entry.Name()]; ok || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(targetDir, entry.Name())); err != nil {
			return fmt.Errorf("remove stale database file %s: %w", entry.Name(), err)
		}
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		source := filepath.Join(src, entry.Name())
		destination := filepath.Join(targetDir, entry.Name())
		resolved, err := paths.ResolveAppFile(destination)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(resolved), 0o700); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if err := restoreDatabaseFile(source, resolved, info.Mode().Perm()); err != nil {
			return fmt.Errorf("restore database file %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func restoredDatabaseSource(tempDir, dataDir string) (string, bool) {
	current := filepath.Join(tempDir, "db")
	if regularDatabaseFile(filepath.Join(current, "server.db")) {
		return current, false
	}
	legacy := filepath.Join(tempDir, filepath.Base(dataDir), "db")
	if regularDatabaseFile(filepath.Join(legacy, "server.db")) {
		return legacy, true
	}
	return current, false
}

func regularDatabaseFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func restoreLegacyDatabaseFile(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("legacy server.db is not a regular file")
	}
	targetDir, err := paths.ResolveAppFile(dst)
	if err != nil {
		return fmt.Errorf("resolve database restore directory: %w", err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return fmt.Errorf("create database restore directory: %w", err)
	}
	destination, err := paths.ResolveAppFile(filepath.Join(targetDir, "server.db"))
	if err != nil {
		return fmt.Errorf("resolve database restore file: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return fmt.Errorf("create database target directory: %w", err)
	}
	if err := restoreDatabaseFile(src, destination, info.Mode().Perm()); err != nil {
		return fmt.Errorf("restore legacy server.db: %w", err)
	}
	return nil
}

func restoreDatabaseFile(src, dst string, mode os.FileMode) (retErr error) {
	input, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := input.Close(); retErr == nil && closeErr != nil {
			retErr = closeErr
		}
	}()
	temp, err := os.CreateTemp(filepath.Dir(dst), ".ipgaze-restore-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() {
		if tempPath != "" {
			_ = os.Remove(tempPath)
		}
	}()
	if _, err := io.Copy(temp, input); err != nil {
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, dst); err != nil {
		return err
	}
	tempPath = ""
	return nil
}
