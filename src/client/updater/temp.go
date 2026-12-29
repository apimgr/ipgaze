package updater

import (
	"fmt"
	"os"
	"path/filepath"

	projectpaths "github.com/apimgr/ipgaze/src/client/paths"
)

func clientUpdateTempPath(tmpDir string) string {
	return filepath.Join(tmpDir, "ipgaze-cli-update.tmp")
}

func createClientUpdateTempDir() (string, error) {
	tmpRoot := filepath.Join(projectpaths.CacheDir(), "tmp")
	if err := os.MkdirAll(tmpRoot, 0o700); err != nil {
		return "", fmt.Errorf("create client cache temporary directory: %w", err)
	}
	if err := os.Chmod(tmpRoot, 0o700); err != nil {
		return "", fmt.Errorf("secure client cache temporary directory: %w", err)
	}
	dir, err := os.MkdirTemp(tmpRoot, "ipgaze-")
	if err != nil {
		return "", fmt.Errorf("create client cache temporary directory: %w", err)
	}
	return dir, nil
}
