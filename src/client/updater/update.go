// Package updater implements CLI auto-update per AI.md PART 32.
// Flow: autodiscover → version check → download from server → SHA-256 verify → atomic swap → re-exec.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/apimgr/ipgaze/src/client/api"
	"github.com/apimgr/ipgaze/src/common/i18n"
	versionutil "github.com/apimgr/ipgaze/src/common/version"
)

// platformKey returns the os-arch key used in the cli_versions map (e.g. "linux-amd64").
func platformKey() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

// binaryFilename returns the expected CLI binary filename for this platform.
func binaryFilename(projectName string) string {
	name := projectName + "-cli-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// removeTemp removes an incomplete update artifact, ignoring an already-absent path.
func removeTemp(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temporary update file: %w", err)
	}
	return nil
}

// CheckResult holds the result of an update check.
type CheckResult struct {
	// Current is the version currently running.
	Current string
	// Available is the version available on the server (empty if none).
	Available string
	// SHA256 is the expected checksum of the available binary.
	SHA256 string
	// BelowMin is true when Current < CLIMinVersion (server refuses old CLIs).
	BelowMin bool
	// MinVersion is the server-required minimum CLI version.
	MinVersion string
}

// AuditLogger records structured CLI audit events without coupling updater to
// the client's logging package.
type AuditLogger func(event string, fields map[string]string)

func recordAudit(loggers []AuditLogger, event string, fields map[string]string) {
	for _, logger := range loggers {
		if logger != nil {
			logger(event, fields)
			return
		}
	}
}

// NeedsUpdate returns true when an update is available.
func (r *CheckResult) NeedsUpdate() bool {
	return r.Available != "" && isOlderVersion(r.Current, r.Available)
}

// CheckForUpdates queries /api/autodiscover and returns whether an update is available.
// It logs cli.update_forced when the running version is below cli_min_version.
func CheckForUpdates(ctx context.Context, client *api.APIClient, currentVersion string, audit ...AuditLogger) (*CheckResult, error) {
	disc, err := client.Autodiscover(ctx)
	if err != nil {
		return nil, fmt.Errorf("autodiscover: %w", err)
	}

	result := &CheckResult{
		Current:    currentVersion,
		MinVersion: disc.CLIMinVersion,
	}

	entry, ok := disc.CLIVersions[platformKey()]
	if ok {
		result.Available = entry.Version
		result.SHA256 = entry.SHA256
	}

	// cli_min_version enforcement (AI.md PART 32)
	if disc.CLIMinVersion != "" && isOlderVersion(currentVersion, disc.CLIMinVersion) {
		result.BelowMin = true
		// Audit event: cli.update_forced
		fmt.Fprintf(os.Stderr, "audit: cli.update_forced current=%s min_required=%s\n",
			currentVersion, disc.CLIMinVersion)
		recordAudit(audit, "cli.update_forced", map[string]string{"current_version": currentVersion, "minimum": disc.CLIMinVersion})
	}

	return result, nil
}

// Do downloads, verifies, and installs the update. Calls re-exec on success.
// Emits audit events to stderr per AI.md PART 32.
func Do(ctx context.Context, client *api.APIClient, projectName, serverBase, currentVersion string, audit ...AuditLogger) error {
	return DoWithLanguage(ctx, client, projectName, serverBase, currentVersion, "en", audit...)
}

// DoWithLanguage downloads, verifies, and installs an update using the selected
// locale for all user-facing output.
func DoWithLanguage(ctx context.Context, client *api.APIClient, projectName, serverBase, currentVersion, lang string, audit ...AuditLogger) error {
	if !i18n.IsSupported(lang) {
		lang = "en"
	}
	result, err := CheckForUpdates(ctx, client, currentVersion, audit...)
	if err != nil {
		return err
	}

	if !result.NeedsUpdate() {
		fmt.Println(i18n.Translate(lang, "client.updater_already"))
		return nil
	}

	fmt.Println(i18n.TranslateFormat(lang, "client.updater_progress", "project", projectName, "current", result.Current, "available", result.Available))

	// Create a unique project-scoped directory for the unverified download.
	tmpDir, err := createClientUpdateTempDir()
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			fmt.Fprintln(os.Stderr, i18n.TranslateFormat(lang, "client.updater_cleanup_error", "error", err.Error()))
		}
	}()

	tmpPath := clientUpdateTempPath(tmpDir)

	filename := binaryFilename(projectName)
	_, err = client.DownloadBinary(ctx, filename, tmpPath)
	if err != nil {
		return errors.Join(fmt.Errorf("download: %w", err), removeTemp(tmpPath))
	}

	// Verify SHA-256 per AI.md PART 32 (same verifyChecksum pattern as PART 22).
	// A missing checksum is fatal: never install an unverified binary — mirrors
	// the hard-abort in the server-side updater (src/updater/update.go).
	if result.SHA256 == "" {
		fmt.Fprintln(os.Stderr, "audit: cli.update_checksum_invalid expected=(none)")
		recordAudit(audit, "cli.update_checksum_invalid", map[string]string{"current_version": result.Current, "available_version": result.Available, "os_arch": platformKey()})
		return errors.Join(errors.New(i18n.Translate(lang, "client.updater_checksum_missing")), removeTemp(tmpPath))
	}
	if err := verifyChecksum(tmpPath, result.SHA256); err != nil {
		// Audit event: cli.update_checksum_invalid
		fmt.Fprintf(os.Stderr, "audit: cli.update_checksum_invalid expected=%s\n", result.SHA256)
		recordAudit(audit, "cli.update_checksum_invalid", map[string]string{"current_version": result.Current, "available_version": result.Available, "os_arch": platformKey()})
		return errors.Join(fmt.Errorf("checksum mismatch: %w", err), removeTemp(tmpPath))
	}

	// Resolve current binary path
	currentPath, err := os.Executable()
	if err != nil {
		return errors.Join(fmt.Errorf("resolve binary path: %w", err), removeTemp(tmpPath))
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return errors.Join(fmt.Errorf("eval symlinks: %w", err), removeTemp(tmpPath))
	}

	// Check write permission on install path
	if err := checkWritable(currentPath); err != nil {
		return errors.Join(errors.New(i18n.TranslateFormat(lang, "client.updater_permission", "path", currentPath)), removeTemp(tmpPath))
	}

	stagedPath, err := stageBinary(currentPath, tmpPath)
	if err != nil {
		return errors.Join(fmt.Errorf("stage binary: %w", err), removeTemp(tmpPath))
	}

	// Atomic swap (platform-specific)
	if err := replaceBinary(currentPath, stagedPath); err != nil {
		return errors.Join(fmt.Errorf("replace binary: %w", err), removeTemp(stagedPath), removeTemp(tmpPath))
	}
	if err := os.Remove(tmpDir); err != nil {
		return fmt.Errorf("remove temporary update directory: %w", err)
	}

	// Audit event: cli.update_completed
	fmt.Fprintf(os.Stderr, "audit: cli.update_completed version=%s\n", result.Available)
	recordAudit(audit, "cli.update_completed", map[string]string{"old_version": result.Current, "new_version": result.Available, "os_arch": platformKey()})
	fmt.Println(i18n.Translate(lang, "client.updater_complete"))

	// Re-exec with original argv to continue the in-progress command
	return restartSelf()
}

// stageBinary copies a verified update beside the installed executable so the
// platform-specific replacement is always an atomic same-directory rename.
func stageBinary(currentPath, verifiedPath string) (stagedPath string, resultErr error) {
	currentInfo, err := os.Stat(currentPath)
	if err != nil {
		return "", fmt.Errorf("stat installed binary: %w", err)
	}
	stagedPath = filepath.Join(filepath.Dir(currentPath), "."+filepath.Base(currentPath)+".new")
	stagedFile, err := os.OpenFile(stagedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, currentInfo.Mode().Perm())
	if err != nil {
		return "", fmt.Errorf("create staged binary: %w", err)
	}
	created := true
	defer func() {
		if created {
			resultErr = errors.Join(resultErr, stagedFile.Close(), removeTemp(stagedPath))
		}
	}()

	verifiedFile, err := os.Open(verifiedPath)
	if err != nil {
		return "", fmt.Errorf("open verified binary: %w", err)
	}
	_, copyErr := io.Copy(stagedFile, verifiedFile)
	closeVerifiedErr := verifiedFile.Close()
	if copyErr != nil {
		return "", errors.Join(fmt.Errorf("copy verified binary: %w", copyErr), closeVerifiedErr)
	}
	if closeVerifiedErr != nil {
		return "", fmt.Errorf("close verified binary: %w", closeVerifiedErr)
	}
	if err := stagedFile.Chmod(currentInfo.Mode().Perm()); err != nil {
		return "", fmt.Errorf("set staged binary permissions: %w", err)
	}
	if err := stagedFile.Sync(); err != nil {
		return "", fmt.Errorf("flush staged binary: %w", err)
	}
	if err := stagedFile.Close(); err != nil {
		return "", fmt.Errorf("close staged binary: %w", err)
	}
	created = false
	return stagedPath, nil
}

// verifyChecksum checks that the file at path has the expected SHA-256 hex digest.
func verifyChecksum(path, expected string) (resultErr error) {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expected {
		return fmt.Errorf("got %s, want %s", got, expected)
	}
	return nil
}

// checkWritable returns an error if the file is not writable by the current user.
func checkWritable(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

// isOlderVersion applies the declared stable, beta, and devel version rules.
func isOlderVersion(a, b string) bool {
	return versionutil.IsOlder(a, b)
}
