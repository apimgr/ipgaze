package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureNoPendingUpdate(t *testing.T) {
	binaryPath := filepath.Join(t.TempDir(), "ipgaze")
	if err := ensureNoPendingUpdate(binaryPath); err != nil {
		t.Fatalf("ensureNoPendingUpdate() without record = %v", err)
	}
	if err := os.WriteFile(binaryPath+".update-pending.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureNoPendingUpdate(binaryPath); !errors.Is(err, ErrUpdatePending) {
		t.Fatalf("ensureNoPendingUpdate() with record = %v, want ErrUpdatePending", err)
	}
}
