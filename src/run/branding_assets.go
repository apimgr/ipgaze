package run

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

func migrateLegacyBrandingAssets(configDir, dataDir string) error {
	legacyDir := filepath.Join(configDir, "assets")
	legacyInfo, err := os.Lstat(legacyDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect legacy branding assets %s: %w", legacyDir, err)
	}
	entries, err := os.ReadDir(legacyDir)
	if err != nil {
		return fmt.Errorf("read legacy branding assets %s: %w", legacyDir, err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "assets"), 0o700); err != nil {
		return fmt.Errorf("create branding asset directory: %w", err)
	}
	assetsDir := filepath.Join(dataDir, "assets")
	leftBehind := legacyInfo.Mode()&os.ModeSymlink != 0
	if leftBehind {
		slog.Warn("legacy branding asset directory is a symlink and will be retained", "path", legacyDir)
	}
	for _, entry := range entries {
		legacyPath := filepath.Join(legacyDir, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			leftBehind = true
			slog.Warn("legacy branding asset was not migrated because it is not a regular file", "path", legacyPath)
			continue
		}
		destination := filepath.Join(assetsDir, entry.Name())
		if _, err := os.Lstat(destination); err == nil {
			leftBehind = true
			slog.Warn("legacy branding asset kept because a data-directory asset already exists", "path", legacyPath)
			continue
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect branding asset destination %s: %w", destination, err)
		}
		if err := copyBrandingAsset(legacyPath, destination); err != nil {
			return err
		}
		if err := os.Remove(legacyPath); err != nil {
			return fmt.Errorf("remove migrated branding asset %s: %w", legacyPath, err)
		}
	}
	if !leftBehind {
		if err := os.Remove(legacyDir); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove empty legacy branding asset directory %s: %w", legacyDir, err)
		}
	}
	return nil
}

func copyBrandingAsset(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open legacy branding asset %s: %w", source, err)
	}
	defer func() { _ = input.Close() }()
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".branding-asset-*")
	if err != nil {
		return fmt.Errorf("create migrated branding asset: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure migrated branding asset: %w", err)
	}
	sourceHash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(temporary, sourceHash), input); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("copy legacy branding asset %s: %w", source, err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync migrated branding asset: %w", err)
	}
	if _, err := temporary.Seek(0, io.SeekStart); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("verify migrated branding asset: %w", err)
	}
	destinationHash := sha256.New()
	if _, err := io.Copy(destinationHash, temporary); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("verify migrated branding asset: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close migrated branding asset: %w", err)
	}
	if !equalHash(sourceHash.Sum(nil), destinationHash.Sum(nil)) {
		return fmt.Errorf("verify migrated branding asset %s: content differs", source)
	}
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("branding asset destination appeared during migration: %s", destination)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect branding asset destination %s: %w", destination, err)
	}
	if err := os.Link(temporaryPath, destination); err != nil {
		return fmt.Errorf("install migrated branding asset %s: %w", destination, err)
	}
	return nil
}

func equalHash(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}
