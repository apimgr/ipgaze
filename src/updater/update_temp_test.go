package updater

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateCacheTempPathUsesApplicationCleanupPrefix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache", "tmp", "run")
	path := updateCacheTempPath(dir, "new")
	if filepath.Dir(path) != dir {
		t.Fatalf("temp path parent = %q, want %q", filepath.Dir(path), dir)
	}
	if !strings.HasPrefix(filepath.Base(path), "ipgaze-") {
		t.Fatalf("temp basename = %q, want cleanup prefix ipgaze-", filepath.Base(path))
	}
}
