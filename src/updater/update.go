package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/tor"

	"github.com/apimgr/ipgaze/src/common/updatechannel"

	"github.com/apimgr/ipgaze/src/paths"
	"github.com/apimgr/ipgaze/src/sourcehealth"
)

// Release represents a GitHub release.
type Release struct {
	TagName     string  `json:"tag_name"`
	Prerelease  bool    `json:"prerelease"`
	PublishedAt string  `json:"published_at"`
	HTMLURL     string  `json:"html_url"`
	Assets      []Asset `json:"assets"`
}

// Asset represents a downloadable release asset.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// githubReleasesAll is a var so tests can override the API endpoint.
var (
	githubReleasesAll = "https://api.github.com/repos/apimgr/ipgaze/releases?per_page=100"
	ErrUpdatePending  = errors.New("a previous update is still pending")
)

// DefaultReleaseSourceURLs returns the built-in GitHub release API endpoint.
func DefaultReleaseSourceURLs() []string {
	return []string{githubReleasesAll}
}

// HealthStatus reports the cached health of the GitHub release source.
func HealthStatus() string {
	if status, ok := sourcehealth.Status("updater_github_releases"); ok {
		return status
	}
	return "ok"
}

// apiRequestTimeout bounds the GitHub releases metadata request. It is short
// because it only ever fetches a small JSON payload.
const apiRequestTimeout = 30 * time.Second

// binaryDownloadTimeout bounds the release binary/checksum download. It is
// longer than apiRequestTimeout since it transfers the actual binary, but an
// explicit ceiling still guards against a hung connection blocking the
// updater forever — the caller's ctx remains the primary cancellation path.
const binaryDownloadTimeout = 10 * time.Minute

const installedUpdateFilename = "update_installed.json"
const updateAttemptEnv = "IPGAZE_UPDATE_ATTEMPT"

type pendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	AutoInstall      bool   `json:"auto_install"`
}

type UpdateRollback struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
}

// InstalledUpdate records the versions of an automatically installed release
// so the new process can emit the PART 17 notification after SMTP is ready.
type InstalledUpdate struct {
	PreviousVersion string `json:"previous_version"`
	NewVersion      string `json:"new_version"`
}

// CheckForUpdate checks GitHub releases for a newer version.
// Returns nil, nil when already up to date or no matching release found.
// buildEpoch is the caller's own embedded BuildEpoch — needed to detect a
// newer nightly published under the devel channel's rolling "devel" tag.
func CheckForUpdate(ctx context.Context, currentVersion, branch string, buildEpoch int64) (*Release, error) {
	if canonical, ok := updatechannel.Normalize(branch); ok {
		branch = canonical
	} else {
		branch = "stable"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubReleasesAll, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	client := tor.NewHTTPClient(apiRequestTimeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		sourcehealth.MarkGone("updater_github_releases", githubReleasesAll, resp.StatusCode, "error")
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}

	var releases []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	sourcehealth.Clear("updater_github_releases")

	for i := range releases {
		r := &releases[i]
		if !matchesBranch(*r, branch) {
			continue
		}
		// Rolling tag: the tag name never changes, so a newer nightly exists
		// only when the release was published after this binary was built
		if r.TagName == "devel" {
			if publishedAfter(r, buildEpoch) {
				return r, nil
			}
			continue
		}
		if r.TagName == currentVersion || strings.TrimPrefix(r.TagName, "v") == currentVersion {
			return nil, nil
		}
		return r, nil
	}
	return nil, nil
}

// CheckForScheduledUpdate selects the newest eligible release newer than the
// running version. Unlike the manual check, the scheduler must skip a recent
// release and continue looking for an older release that has cleared the
// configured defer window.
func CheckForScheduledUpdate(ctx context.Context, currentVersion, branch string, buildEpoch int64, deferDays int) (*Release, error) {
	if canonical, ok := updatechannel.Normalize(branch); ok {
		branch = canonical
	} else {
		branch = "stable"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubReleasesAll, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := tor.NewHTTPClient(apiRequestTimeout).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		sourcehealth.MarkGone("updater_github_releases", githubReleasesAll, resp.StatusCode, "error")
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	var releases []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	sourcehealth.Clear("updater_github_releases")
	for i := range releases {
		release := &releases[i]
		if !matchesBranch(*release, branch) {
			continue
		}
		if release.TagName == "devel" {
			if publishedAfter(release, buildEpoch) {
				return release, nil
			}
			continue
		}
		if release.TagName == currentVersion || strings.TrimPrefix(release.TagName, "v") == currentVersion {
			return nil, nil
		}
		if IsEligible(*release, deferDays) {
			return release, nil
		}
	}
	return nil, nil
}

// DoUpdate downloads the release binary, verifies its SHA-256 checksum, and
// atomically replaces the running binary. The caller is responsible for
// restarting the process (RestartSelf) afterwards.
func DoUpdate(ctx context.Context, release *Release) (retErr error) {
	currentPath, err := executablePath()
	if err != nil {
		return fmt.Errorf("cannot resolve executable path: %w", err)
	}
	if err := validateManualUpdateTarget(currentPath); err != nil {
		return err
	}

	assetName := getBinaryName()
	var downloadURL string
	for _, a := range release.Assets {
		if a.Name == assetName {
			downloadURL = a.BrowserDownloadURL
			break
		}
	}
	if downloadURL == "" {
		return fmt.Errorf("no binary asset found for %s/%s (want %q)", runtime.GOOS, runtime.GOARCH, assetName)
	}

	client := tor.NewHTTPClient(binaryDownloadTimeout)

	// Fetch expected SHA-256 from the release's sha256.txt asset — abort if
	// unavailable. Per AI.md PART 22 the checksum is published as a single
	// sha256.txt asset with "{sha256}  {filename}" lines (MANDATORY).
	expectedSum, err := fetchExpectedChecksum(ctx, client, release, assetName)
	if err != nil {
		return fmt.Errorf("failed to fetch checksum: %w", err)
	}

	// Download new binary to temp file while simultaneously hashing.
	tmpDir, err := paths.CreateProjectTempDir()
	if err != nil {
		return fmt.Errorf("cannot create update temp directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary update directory: %w", err))
		}
	}()

	tmpFile, err := os.CreateTemp(tmpDir, "ipgaze-update-*")
	if err != nil {
		return fmt.Errorf("cannot create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary update file: %w", err))
		}
	}()

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return errors.Join(err, tmpFile.Close())
	}
	dlResp, err := client.Do(dlReq)
	if err != nil {
		return errors.Join(fmt.Errorf("download failed: %w", err), tmpFile.Close())
	}
	defer func() {
		if err := dlResp.Body.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close downloaded response: %w", err))
		}
	}()
	if dlResp.StatusCode != http.StatusOK {
		return errors.Join(fmt.Errorf("download HTTP %d", dlResp.StatusCode), tmpFile.Close())
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, h), dlResp.Body); err != nil {
		return errors.Join(fmt.Errorf("write failed: %w", err), tmpFile.Close())
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temporary update file: %w", err)
	}

	// Verify checksum before touching the running binary.
	actualSum := hex.EncodeToString(h.Sum(nil))
	if actualSum != expectedSum {
		return fmt.Errorf("checksum mismatch: expected %s got %s — aborting", expectedSum, actualSum)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return fmt.Errorf("failed to set permissions: %w", err)
		}
	}

	return replaceBinary(currentPath, tmpPath)
}

// StageUpdate downloads a verified release into dataDir/update for the root
// startup phase to install. The running executable is never modified here.
func StageUpdate(ctx context.Context, release *Release, dataDir string) (string, error) {
	currentPath, err := executablePath()
	if err != nil {
		return "", err
	}
	if err := ensureNoPendingUpdate(currentPath); err != nil {
		return "", err
	}
	assetName := getBinaryName()
	var downloadURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			downloadURL = asset.BrowserDownloadURL
			break
		}
	}
	if downloadURL == "" {
		return "", fmt.Errorf("no binary asset found for %s/%s (want %q)", runtime.GOOS, runtime.GOARCH, assetName)
	}
	client := tor.NewHTTPClient(binaryDownloadTimeout)
	expectedSum, err := fetchExpectedChecksum(ctx, client, release, assetName)
	if err != nil {
		return "", fmt.Errorf("failed to fetch checksum: %w", err)
	}
	tmpDir, err := paths.CreateProjectTempDir()
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpBinary := filepath.Join(tmpDir, "ipgaze.new")
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download HTTP %d", response.StatusCode)
	}
	file, err := os.OpenFile(tmpBinary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hash), response.Body)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return "", errors.Join(copyErr, closeErr)
	}
	actualSum := hex.EncodeToString(hash.Sum(nil))
	if actualSum != expectedSum {
		return "", fmt.Errorf("checksum mismatch: expected %s got %s", expectedSum, actualSum)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpBinary, 0o755); err != nil {
			return "", err
		}
	}
	updateDir := filepath.Join(dataDir, "update")
	if info, err := os.Lstat(updateDir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("update staging path is not a directory")
		}
		if err := os.RemoveAll(updateDir); err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return "", err
	}
	for name, contents := range map[string][]byte{
		"ipgaze.sha256":  []byte(actualSum + "\n"),
		"ipgaze.version": []byte(strings.TrimPrefix(release.TagName, "v") + "\n" + release.PublishedAt + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(updateDir, name), contents, 0o600); err != nil {
			_ = os.RemoveAll(updateDir)
			return "", err
		}
	}
	if err := os.Rename(tmpBinary, filepath.Join(updateDir, "ipgaze.new")); err != nil {
		_ = os.RemoveAll(updateDir)
		return "", err
	}
	return strings.TrimPrefix(release.TagName, "v"), nil
}

func ensureNoPendingUpdate(currentPath string) error {
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return ErrUpdatePending
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ApplyStagedUpdate verifies and installs a staged update. It returns false
// when no staged binary exists. On success it re-executes the new program.
func ApplyStagedUpdate(dataDir, currentVersion string, currentBuildEpoch int64) (bool, error) {
	return ApplyStagedUpdateWithAutoInstall(dataDir, currentVersion, currentBuildEpoch, false)
}

// ApplyStagedUpdateWithAutoInstall verifies and installs a staged update. When
// autoInstall is true, it persists the version pair for the new process before
// restarting so that process can send the installed-update notification.
func ApplyStagedUpdateWithAutoInstall(dataDir, currentVersion string, currentBuildEpoch int64, autoInstall bool) (bool, error) {
	updateDir := filepath.Join(dataDir, "update")
	if _, err := os.Lstat(filepath.Join(updateDir, "ipgaze.new")); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	stagedVersion := StagedVersion(dataDir)
	_, err := verifyStagedUpdate(dataDir, currentVersion, currentBuildEpoch)
	if err != nil {
		return false, err
	}
	if stagedVersion == "" || stagedVersion != StagedVersion(dataDir) {
		return false, errors.New("staged update version changed during verification")
	}
	if err := removeIfExists(filepath.Join(updateDir, stagedVersion+".ready")); err != nil {
		return false, fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	currentPath, err := os.Executable()
	if err != nil {
		return false, err
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return false, err
	}
	if err := preparePendingUpdate(currentPath, currentVersion, stagedVersion, autoInstall); err != nil {
		return false, err
	}
	replacementDir, err := createProtectedReplacementDir(currentPath)
	if err != nil {
		_ = clearPendingUpdate(currentPath, stagedVersion)
		return false, err
	}
	defer func() { _ = os.RemoveAll(replacementDir) }()
	verifiedBinary, err := copyTrustedStagedBinary(dataDir, stagedVersion, currentVersion, currentBuildEpoch, replacementDir)
	if err != nil {
		_ = clearPendingUpdate(currentPath, stagedVersion)
		return false, err
	}
	if err := removeStagedFiles(updateDir); err != nil {
		_ = clearPendingUpdate(currentPath, stagedVersion)
		return false, err
	}
	if err := os.Setenv(updateAttemptEnv, stagedVersion); err != nil {
		_ = clearPendingUpdate(currentPath, stagedVersion)
		return false, fmt.Errorf("set update attempt marker: %w", err)
	}
	if err := replaceBinary(currentPath, verifiedBinary); err != nil {
		_ = clearPendingUpdate(currentPath, stagedVersion)
		_ = os.Unsetenv(updateAttemptEnv)
		return false, err
	}
	return true, restartSelf()
}

// BeginUpdateAttempt starts the startup deadline for a pending update. The
// returned callback stops the watchdog after local readiness has succeeded.
func BeginUpdateAttempt(dataDir, version string) func() {
	if strings.TrimSpace(os.Getenv(updateAttemptEnv)) != version || version == "" {
		return func() {}
	}
	currentPath, err := executablePath()
	if err != nil {
		return func() {}
	}
	pending, err := readPendingUpdate(currentPath)
	if err != nil || pending.AttemptedVersion != version {
		return func() {}
	}
	timer := time.AfterFunc(60*time.Second, func() {
		log.Printf("update candidate %s did not become ready before the startup deadline", version)
		os.Exit(1)
	})
	return func() { timer.Stop() }
}

// UpdateAttemptMatches reports whether the updater marked this version as the
// current one-shot startup attempt.
func UpdateAttemptMatches(version string) bool {
	return version != "" && strings.TrimSpace(os.Getenv(updateAttemptEnv)) == version
}

// MarkUpdateReady records readiness only for the matching pending candidate.
func MarkUpdateReady(dataDir, version string) error {
	currentPath, err := executablePath()
	if err != nil {
		return err
	}
	pending, err := readPendingUpdate(currentPath)
	if err != nil {
		return err
	}
	if pending.AttemptedVersion != version || strings.TrimSpace(os.Getenv(updateAttemptEnv)) != version {
		return errors.New("update attempt marker does not match the pending candidate")
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return err
	}
	if err := writePrivateMarker(filepath.Join(updateDir, version+".ready"), version); err != nil {
		return err
	}
	if pending.AutoInstall {
		if err := writeInstalledUpdate(dataDir, InstalledUpdate{PreviousVersion: pending.PreviousVersion, NewVersion: version}); err != nil {
			log.Printf("Warning: could not record installed update notification: %v", err)
		}
	}
	return os.Unsetenv(updateAttemptEnv)
}

// RecoverPendingUpdate finalizes a ready update or restores the previous
// executable after a candidate failed before readiness. It returns true when
// recovery re-executed the restored binary.
func RecoverPendingUpdate(dataDir, currentVersion string) (bool, error) {
	currentPath, err := executablePath()
	if err != nil {
		return false, err
	}
	return recoverPendingUpdateAt(dataDir, currentPath, currentVersion)
}

func recoverPendingUpdateAt(dataDir, currentPath, currentVersion string) (bool, error) {
	pending, err := readPendingUpdate(currentPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(os.Getenv(updateAttemptEnv)) == pending.AttemptedVersion && currentVersion == pending.AttemptedVersion {
		return false, nil
	}
	readyPath := filepath.Join(dataDir, "update", pending.AttemptedVersion+".ready")
	if markerMatches(readyPath, pending.AttemptedVersion) && currentVersion == pending.AttemptedVersion {
		if err := finalizePendingUpdate(dataDir, currentPath, pending.AttemptedVersion); err != nil {
			return false, err
		}
		return false, nil
	}
	previousPath := currentPath + ".previous"
	info, err := os.Lstat(previousPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("pending update backup is missing or invalid")
	}
	restorePath := currentPath + ".rollback"
	if err := removeIfExists(restorePath); err != nil {
		return false, err
	}
	if err := copyFileAtomic(previousPath, restorePath, info.Mode().Perm()); err != nil {
		return false, fmt.Errorf("prepare previous update binary: %w", err)
	}
	if err := replaceBinary(currentPath, restorePath); err != nil {
		return false, fmt.Errorf("restore previous update binary: %w", err)
	}
	if err := os.Chmod(currentPath, info.Mode().Perm()); err != nil {
		return false, fmt.Errorf("restore previous update permissions: %w", err)
	}
	rollback := UpdateRollback{
		PreviousVersion:  pending.PreviousVersion,
		AttemptedVersion: pending.AttemptedVersion,
		FailureStage:     "readiness",
		Reason:           "candidate_not_ready",
	}
	contents, err := json.Marshal(rollback)
	if err != nil {
		return false, err
	}
	if err := writePrivateFile(filepath.Join(dataDir, "update_rollback.json"), contents); err != nil {
		return false, fmt.Errorf("persist update rollback result: %w", err)
	}
	if err := os.Chmod(filepath.Join(dataDir, "update_rollback.json"), 0o644); err != nil {
		return false, fmt.Errorf("make update rollback result readable after privilege drop: %w", err)
	}
	if err := clearPendingUpdate(currentPath, pending.AttemptedVersion); err != nil {
		return false, fmt.Errorf("clear rolled back update state: %w", err)
	}
	log.Printf("update rollback started previous_version=%s attempted_version=%s failure_stage=readiness reason=candidate_not_ready", pending.PreviousVersion, pending.AttemptedVersion)
	if err := restartSelf(); err != nil {
		return false, fmt.Errorf("restart restored update binary: %w", err)
	}
	return true, nil
}

// TakeUpdateRollback reads and removes the one-time rollback result.
func TakeUpdateRollback(dataDir string) (*UpdateRollback, error) {
	path := filepath.Join(dataDir, "update_rollback.json")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("update rollback record is not a regular file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rollback UpdateRollback
	if err := json.Unmarshal(contents, &rollback); err != nil {
		return nil, err
	}
	if rollback.PreviousVersion == "" || rollback.AttemptedVersion == "" || rollback.FailureStage == "" || rollback.Reason == "" {
		return nil, errors.New("update rollback record is incomplete")
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	return &rollback, nil
}

func preparePendingUpdate(currentPath, previousVersion, attemptedVersion string, autoInstall bool) error {
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return errors.New("a previous update is still pending")
	} else if !os.IsNotExist(err) {
		return err
	}
	info, err := os.Stat(currentPath)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("installed update target is not a regular file")
	}
	previousPath := currentPath + ".previous"
	if err := removeIfExists(previousPath); err != nil {
		return err
	}
	if err := copyFileAtomic(currentPath, previousPath, info.Mode().Perm()); err != nil {
		return fmt.Errorf("preserve previous update binary: %w", err)
	}
	record := pendingUpdate{PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, InstallPath: currentPath, AutoInstall: autoInstall}
	contents, err := json.Marshal(record)
	if err != nil {
		_ = os.Remove(previousPath)
		return err
	}
	if err := writePrivateFile(currentPath+".update-pending.json", contents); err != nil {
		_ = os.Remove(previousPath)
		return err
	}
	return nil
}

func readPendingUpdate(currentPath string) (pendingUpdate, error) {
	path := currentPath + ".update-pending.json"
	info, err := os.Lstat(path)
	if err != nil {
		return pendingUpdate{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return pendingUpdate{}, errors.New("pending update record is not a private regular file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return pendingUpdate{}, err
	}
	var pending pendingUpdate
	if err := json.Unmarshal(contents, &pending); err != nil {
		return pendingUpdate{}, err
	}
	if pending.PreviousVersion == "" || pending.AttemptedVersion == "" || pending.InstallPath != currentPath {
		return pendingUpdate{}, errors.New("pending update record is invalid")
	}
	return pending, nil
}

func finalizePendingUpdate(dataDir, currentPath, version string) error {
	if err := os.Remove(currentPath + ".update-pending.json"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(currentPath + ".previous"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := removeIfExists(filepath.Join(dataDir, "update", version+".ready")); err != nil {
		return err
	}
	return nil
}

func clearPendingUpdate(currentPath, version string) error {
	return errors.Join(removeIfExists(currentPath+".update-pending.json"), removeIfExists(currentPath+".previous"))
}

func removeStagedFiles(updateDir string) error {
	var errs []error
	for _, name := range []string{"ipgaze.new", "ipgaze.sha256"} {
		if err := removeIfExists(filepath.Join(updateDir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func copyFileAtomic(sourcePath, destinationPath string, mode os.FileMode) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	temp, err := os.CreateTemp(filepath.Dir(destinationPath), ".update-previous-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if _, err := io.Copy(temp, source); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, destinationPath)
}

func writePrivateFile(path string, contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".update-record-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(contents); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func writePrivateMarker(path, version string) error {
	return writePrivateFile(path, []byte(version+"\n"))
}

func markerMatches(path, version string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	contents, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(contents)) == version
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func executablePath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func writeInstalledUpdate(dataDir string, update InstalledUpdate) error {
	contents, err := json.Marshal(update)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(dataDir, ".update-installed-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(append(contents, '\n')); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, filepath.Join(dataDir, installedUpdateFilename))
}

// TakeInstalledUpdate reads and removes the one-time record for the most
// recent automatically installed release.
func TakeInstalledUpdate(dataDir string) (*InstalledUpdate, error) {
	path := filepath.Join(dataDir, installedUpdateFilename)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("installed update record is not a regular file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	var update InstalledUpdate
	if err := json.Unmarshal(contents, &update); err != nil {
		return nil, err
	}
	if update.PreviousVersion == "" || update.NewVersion == "" {
		return nil, errors.New("installed update record has an empty version")
	}
	return &update, nil
}

// copyTrustedStagedBinary copies staged bytes into an owner-only temp directory
// and validates that exact copy against the checksum published by GitHub.
func copyTrustedStagedBinary(dataDir, version, currentVersion string, currentBuildEpoch int64, replacementDir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), apiRequestTimeout*2)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, githubReleasesAll, nil)
	if err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	request.Header.Set("Accept", "application/vnd.github.v3+json")
	client := tor.NewHTTPClient(apiRequestTimeout)
	response, err := client.Do(request)
	if err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("cannot verify staged update against published release")
	}
	var releases []Release
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&releases); err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	var release *Release
	for i := range releases {
		if strings.TrimPrefix(releases[i].TagName, "v") == strings.TrimPrefix(version, "v") {
			release = &releases[i]
			break
		}
	}
	if release == nil {
		return "", errors.New("staged update version is not a published release")
	}
	if !isNewerVersion(version, currentVersion, []string{version, release.PublishedAt}, currentBuildEpoch) {
		return "", errors.New("staged update version is not newer than the running version")
	}
	expected, err := fetchExpectedChecksum(ctx, client, release, getBinaryName())
	if err != nil {
		return "", errors.New("cannot verify staged update against published release checksum")
	}
	source, err := openStagedUpdateFileNoFollow(filepath.Join(dataDir, "update", "ipgaze.new"))
	if err != nil {
		return "", errors.New("cannot read staged update binary")
	}
	defer func() { _ = source.Close() }()
	destinationPath := filepath.Join(replacementDir, "ipgaze.verified")
	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return "", errors.New("cannot create protected update copy")
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(destination, hash), source)
	closeErr := destination.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		_ = os.Remove(destinationPath)
		return "", errors.New("cannot copy staged update binary")
	}
	actual := hash.Sum(nil)
	if !strings.EqualFold(expected, hex.EncodeToString(actual[:])) {
		_ = os.Remove(destinationPath)
		return "", errors.New("staged update does not match the published release checksum")
	}
	return destinationPath, nil
}

// StagedVersion returns the staged release version when its metadata is a
// regular file; an empty string means no trustworthy version is available.
func StagedVersion(dataDir string) string {
	path := filepath.Join(dataDir, "update", "ipgaze.version")
	contents, err := readStagedUpdateFileNoFollow(path)
	if err != nil {
		return ""
	}
	lines := strings.SplitN(strings.TrimSpace(string(contents)), "\n", 2)
	return strings.TrimSpace(lines[0])
}

func verifyStagedUpdate(dataDir, currentVersion string, currentBuildEpoch int64) (string, error) {
	updateDir := filepath.Join(dataDir, "update")
	newBinary := filepath.Join(updateDir, "ipgaze.new")
	info, err := os.Lstat(updateDir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("staged update path is not a directory")
	}
	versionBytes, err := readStagedUpdateFileNoFollow(filepath.Join(updateDir, "ipgaze.version"))
	if err != nil {
		return "", err
	}
	versionLines := strings.SplitN(strings.TrimSpace(string(versionBytes)), "\n", 2)
	version := strings.TrimSpace(versionLines[0])
	if version == "" || !isNewerVersion(version, currentVersion, versionLines, currentBuildEpoch) {
		return "", fmt.Errorf("staged version %q is not newer than %q", version, currentVersion)
	}
	expectedBytes, err := readStagedUpdateFileNoFollow(filepath.Join(updateDir, "ipgaze.sha256"))
	if err != nil {
		return "", err
	}
	expected := strings.TrimSpace(string(expectedBytes))
	contents, err := readStagedUpdateFileNoFollow(newBinary)
	if err != nil {
		return "", err
	}
	actual := sha256.Sum256(contents)
	if !strings.EqualFold(expected, hex.EncodeToString(actual[:])) {
		return "", errors.New("staged update checksum mismatch")
	}
	return newBinary, nil
}

func readStagedUpdateFileNoFollow(path string) ([]byte, error) {
	file, err := openStagedUpdateFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	contents, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	return contents, nil
}

func isNewerVersion(candidate, current string, versionLines []string, currentBuildEpoch int64) bool {
	candidate = strings.TrimPrefix(candidate, "v")
	current = strings.TrimPrefix(current, "v")
	if current == "devel" {
		if candidate != "devel" || len(versionLines) != 2 || currentBuildEpoch <= 0 {
			return false
		}
		published, err := time.Parse(time.RFC3339, strings.TrimSpace(versionLines[1]))
		return err == nil && published.Unix() > currentBuildEpoch
	}
	candidate, _, _ = strings.Cut(candidate, "+")
	current, _, _ = strings.Cut(current, "+")
	candidateCore, candidatePre, _ := strings.Cut(candidate, "-")
	currentCore, currentPre, _ := strings.Cut(current, "-")
	candidateParts := strings.Split(candidateCore, ".")
	currentParts := strings.Split(currentCore, ".")
	if len(candidateParts) != 3 || len(currentParts) != 3 {
		return false
	}
	for index := range candidateParts {
		candidatePart, candidateErr := strconv.ParseUint(candidateParts[index], 10, 64)
		currentPart, currentErr := strconv.ParseUint(currentParts[index], 10, 64)
		if candidateErr != nil || currentErr != nil {
			return false
		}
		if candidatePart != currentPart {
			return candidatePart > currentPart
		}
	}
	if currentPre == "" {
		return false
	}
	if candidatePre == "" {
		return true
	}
	if candidatePre == currentPre {
		return false
	}
	candidateIDs := strings.Split(candidatePre, ".")
	currentIDs := strings.Split(currentPre, ".")
	for index := 0; index < len(candidateIDs) && index < len(currentIDs); index++ {
		candidateID, currentID := candidateIDs[index], currentIDs[index]
		candidateNumber, candidateErr := strconv.ParseUint(candidateID, 10, 64)
		currentNumber, currentErr := strconv.ParseUint(currentID, 10, 64)
		switch {
		case candidateErr == nil && currentErr == nil:
			if candidateNumber != currentNumber {
				return candidateNumber > currentNumber
			}
		case candidateErr == nil:
			return false
		case currentErr == nil:
			return true
		case candidateID != currentID:
			return candidateID > currentID
		}
	}
	return len(candidateIDs) > len(currentIDs)
}

// getBinaryName returns the expected release asset name for the current platform.
func getBinaryName() string {
	name := "ipgaze-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// fetchExpectedChecksum downloads the release's sha256.txt asset and returns
// the lowercase SHA-256 hash recorded for assetName. Per AI.md PART 22 each
// line is "{sha256}  {filename}". Returns an error if the asset is missing or
// has no entry for assetName, so DoUpdate aborts rather than skipping the check.
func fetchExpectedChecksum(ctx context.Context, client *http.Client, release *Release, assetName string) (string, error) {
	var checksumsURL string
	for _, a := range release.Assets {
		if a.Name == "sha256.txt" {
			checksumsURL = a.BrowserDownloadURL
			break
		}
	}
	if checksumsURL == "" {
		return "", fmt.Errorf("release has no sha256.txt asset")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumsURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("checksum fetch failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksum download failed: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("checksum read failed: %w", err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %s", assetName)
}

// IsEligible reports whether a release is eligible given a defer_days window.
// Per AI.md PART 22: a release is eligible only once now - published_at >= deferDays.
// deferDays == 0 means immediately eligible; negative values are treated as 0.
func IsEligible(r Release, deferDays int) bool {
	if deferDays <= 0 {
		return true
	}
	if r.PublishedAt == "" {
		return false
	}
	published, err := time.Parse(time.RFC3339, r.PublishedAt)
	if err != nil {
		return false
	}
	return time.Since(published) >= time.Duration(deferDays)*24*time.Hour
}

// publishedAfter reports whether a release was published after the given build
// epoch (Unix seconds, UTC). A zero or unparseable epoch, or a release with no
// published_at, is treated as "not newer" so an unstamped binary never
// re-downloads the same rolling nightly on every check.
func publishedAfter(r *Release, buildEpoch int64) bool {
	if buildEpoch <= 0 || r.PublishedAt == "" {
		return false
	}
	published, err := time.Parse(time.RFC3339, r.PublishedAt)
	if err != nil {
		return false
	}
	return published.Unix() > buildEpoch
}

// matchesBranch reports whether a release belongs to the requested update channel.
// Channels are cumulative: devel ⊇ beta ⊇ stable.
func matchesBranch(r Release, branch string) bool {
	if canonical, ok := updatechannel.Normalize(branch); ok {
		branch = canonical
	} else {
		branch = "stable"
	}
	isBeta := strings.HasSuffix(r.TagName, "-beta")
	isDevel := r.TagName == "devel"
	isStable := !r.Prerelease && !isDevel
	switch branch {
	case "stable":
		return isStable
	case "beta":
		return isStable || isBeta
	case "devel":
		return isStable || isBeta || isDevel
	default:
		return false
	}
}

// RestartSelf re-executes or restarts the process after a successful update.
// On Unix this replaces the current process image via exec(2); on Windows it
// spawns a new process and exits.
func RestartSelf() error {
	return restartSelf()
}

// RestartServer starts the installed binary as the server after a manual
// update, preserving startup flags while removing the immediate update command.
func RestartServer() error {
	return restartServer()
}

func serverRestartArgs(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	result := []string{args[0]}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--update" || arg == "-update" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "--update=") || strings.HasPrefix(arg, "-update=") {
			continue
		}
		result = append(result, arg)
	}
	return result
}

// RestartService restarts the platform service manager entry for ipgaze.
// On Linux it delegates to systemctl; on macOS to launchctl; on Windows to sc.exe.
// Call this instead of RestartSelf when ipgaze is running as a managed service.
func RestartService() error {
	return restartService()
}

// RestartServiceDeferred queues a service restart without waiting for the
// current service process to stop. Scheduled tasks use this to let their
// scheduler job return before the service manager begins shutdown.
func RestartServiceDeferred(userService bool) error {
	return restartServiceDeferred(userService)
}
