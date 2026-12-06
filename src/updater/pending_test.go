package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConsumePendingUpdateAttemptIsOneShot(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	if err := preparePendingUpdateAttempt(dataDir, binaryPath, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("preparePendingUpdateAttempt() error = %v", err)
	}
	updateDir := filepath.Join(dataDir, "update")
	attemptPath := filepath.Join(updateDir, "1.2.4.attempt")
	t.Setenv(updateAttemptEnv, "")
	consumed, err := consumePendingUpdateAttemptAt(dataDir, binaryPath, "1.2.4")
	if err != nil || !consumed {
		t.Fatalf("consumePendingUpdateAttemptAt() = %t, %v; want true, nil", consumed, err)
	}
	if got := os.Getenv(updateAttemptEnv); got != "1.2.4" {
		t.Fatalf("attempt environment = %q, want 1.2.4", got)
	}
	if _, err := os.Lstat(attemptPath); !os.IsNotExist(err) {
		t.Fatalf("attempt marker remains after consumption: %v", err)
	}
	consumedContents, err := os.ReadFile(attemptPath + ".consumed")
	if err != nil || string(consumedContents) != "1.2.4\n" {
		t.Fatalf("consumed marker = %q, %v; want version marker", consumedContents, err)
	}
	if err := os.Unsetenv(updateAttemptEnv); err != nil {
		t.Fatal(err)
	}
	consumed, err = consumePendingUpdateAttemptAt(dataDir, binaryPath, "1.2.4")
	if err != nil || consumed {
		t.Fatalf("second consumePendingUpdateAttemptAt() = %t, %v; want false, nil", consumed, err)
	}
	if os.Getenv(updateAttemptEnv) != "" {
		t.Fatal("consumed marker was replayed into the environment")
	}
}

func TestConsumePendingUpdateAttemptRejectsVersionMismatch(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	if err := preparePendingUpdateAttempt(dataDir, binaryPath, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("preparePendingUpdateAttempt() error = %v", err)
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := os.WriteFile(filepath.Join(updateDir, "1.2.4.attempt"), []byte("1.2.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if consumed, err := consumePendingUpdateAttemptAt(dataDir, binaryPath, "1.2.4"); err == nil || consumed {
		t.Fatalf("consumePendingUpdateAttemptAt() = %t, %v; want mismatch error", consumed, err)
	}
}

func TestConsumePendingUpdateAttemptWithoutPendingRecord(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("current"), 0o755); err != nil {
		t.Fatal(err)
	}
	consumed, err := consumePendingUpdateAttemptAt(filepath.Join(dir, "data"), binaryPath, "1.2.3")
	if err != nil || consumed {
		t.Fatalf("consumePendingUpdateAttemptAt() = %t, %v; want false, nil", consumed, err)
	}
}

func TestPreparePendingUpdateAttemptClearsStaleReadyMarker(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	readyPath := filepath.Join(updateDir, "1.2.4.ready")
	if err := writePrivateMarker(readyPath, "1.2.4"); err != nil {
		t.Fatal(err)
	}
	if err := preparePendingUpdateAttempt(dataDir, binaryPath, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("preparePendingUpdateAttempt() error = %v", err)
	}
	if _, err := os.Lstat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("stale ready marker remains: %v", err)
	}
}

func TestValidatePendingServiceAttemptRequiresAttemptOrReadyMarker(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "ipgaze")
	if err := os.WriteFile(binaryPath, []byte("candidate"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	if err := preparePendingUpdateAttempt(dataDir, binaryPath, "1.2.3", "1.2.4"); err != nil {
		t.Fatalf("preparePendingUpdateAttempt() error = %v", err)
	}
	if err := validatePendingServiceAttemptAt(dataDir, binaryPath, "1.2.4", false); err == nil {
		t.Fatal("service startup without a consumed attempt or ready marker was accepted")
	}
	if err := validatePendingServiceAttemptAt(dataDir, binaryPath, "1.2.4", true); err != nil {
		t.Fatalf("service startup with consumed attempt = %v", err)
	}
	if err := writePrivateMarker(filepath.Join(dataDir, "update", "1.2.4.ready"), "1.2.4"); err != nil {
		t.Fatal(err)
	}
	if err := validatePendingServiceAttemptAt(dataDir, binaryPath, "1.2.4", false); err != nil {
		t.Fatalf("service startup with matching ready marker = %v", err)
	}
	if err := validatePendingServiceAttemptAt(dataDir, binaryPath, "1.2.5", true); err == nil {
		t.Fatal("service startup with a different binary version was accepted")
	}
}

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
