//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuiteTempRootUsesProjectTempRoot(t *testing.T) {
	projectTempRoot := t.TempDir()
	t.Setenv("IPGAZE_E2E_TMPDIR", "")
	t.Setenv("PROJECT_TMP_DIR", projectTempRoot)

	got, err := suiteTempRoot()
	if err != nil {
		t.Fatalf("suiteTempRoot() error = %v", err)
	}
	wantPrefix := filepath.Join(projectTempRoot, "runs") + string(os.PathSeparator)
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("suiteTempRoot() = %q, want path under %q", got, wantPrefix)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(got); err != nil {
			t.Errorf("remove E2E temp root: %v", err)
		}
	})
}
