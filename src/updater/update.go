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
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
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
	githubReleasesAll  = "https://api.github.com/repos/apimgr/ipgaze/releases?per_page=100"
	githubReleaseByTag = "https://api.github.com/repos/apimgr/ipgaze/releases/tags/"
	ErrUpdatePending   = errors.New("a previous update is still pending")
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

var strictReleaseSemVer = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var strictBetaSemVer = regexp.MustCompile(`^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)

// binaryDownloadTimeout bounds the release binary/checksum download. It is
// longer than apiRequestTimeout since it transfers the actual binary, but an
// explicit ceiling still guards against a hung connection blocking the
// updater forever — the caller's ctx remains the primary cancellation path.
const binaryDownloadTimeout = 10 * time.Minute

func updateCacheDir(configured []string) string {
	if len(configured) > 0 && strings.TrimSpace(configured[0]) != "" {
		return configured[0]
	}
	return paths.GetDirectories().Cache
}

const installedUpdateFilename = "update_installed.json"
const updateAttemptEnv = "IPGAZE_UPDATE_ATTEMPT"
const updateCacheTempPrefix = "ipgaze-update-"

func updateCacheTempPath(dir, name string) string {
	return filepath.Join(dir, updateCacheTempPrefix+name)
}

type pendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
	AutoInstall      bool   `json:"auto_install"`
}

type UpdateRollback struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
	RollbackFailed   bool   `json:"rollback_failed,omitempty"`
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
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())

	client := tor.NewHTTPClient(apiRequestTimeout)
	resp, err := httpretry.Do(ctx, client, req, 3, time.Second, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		sourcehealth.Clear("updater_github_releases")
		return nil, nil
	}
	if resp.StatusCode == http.StatusGone {
		sourcehealth.MarkGone("updater_github_releases", githubReleasesAll, resp.StatusCode, "error")
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}

	var releases []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	sourcehealth.Clear("updater_github_releases")

	return selectUpdateRelease(releases, currentVersion, branch, buildEpoch, 0)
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
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	resp, err := httpretry.Do(ctx, tor.NewHTTPClient(apiRequestTimeout), req, 3, time.Second, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		sourcehealth.Clear("updater_github_releases")
		return nil, nil
	}
	if resp.StatusCode == http.StatusGone {
		sourcehealth.MarkGone("updater_github_releases", githubReleasesAll, resp.StatusCode, "error")
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	var releases []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&releases); err != nil {
		return nil, err
	}
	sourcehealth.Clear("updater_github_releases")
	return selectUpdateRelease(releases, currentVersion, branch, buildEpoch, deferDays)
}

func selectUpdateRelease(releases []Release, currentVersion, branch string, buildEpoch int64, deferDays int) (*Release, error) {
	if canonical, ok := updatechannel.Normalize(branch); ok {
		branch = canonical
	} else {
		branch = "stable"
	}
	candidates := make([]Release, 0, len(releases))
	for _, release := range releases {
		kind := releaseVersionKind(release.TagName)
		if !matchesBranch(release, branch) || kind == "" {
			continue
		}
		if branch != "stable" {
			if _, ok := releasePublishedAt(release); !ok {
				continue
			}
		}
		if branch != "devel" && deferDays > 0 && !IsEligible(release, deferDays) {
			continue
		}
		candidates = append(candidates, release)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	var candidate *Release
	switch branch {
	case "stable":
		candidate = newestStableRelease(candidates)
	case "beta":
		candidate = newestBetaChannelRelease(candidates)
	case "devel":
		candidate = newestPublishedRelease(candidates)
	}
	if candidate == nil || !releaseIsNewer(*candidate, currentVersion, releases, buildEpoch) {
		return nil, nil
	}
	return candidate, nil
}

func releaseVersionKind(tag string) string {
	normalized := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	if normalized == "devel" {
		return "devel"
	}
	if strictReleaseSemVer.MatchString(tag) {
		return "stable"
	}
	if strictBetaSemVer.MatchString(tag) {
		return "beta-semver"
	}
	if strings.HasSuffix(normalized, "-beta") {
		stamp := strings.TrimSuffix(normalized, "-beta")
		if len(stamp) == 14 {
			if _, err := time.Parse("20060102150405", stamp); err == nil {
				return "beta-timestamp"
			}
		}
	}
	return ""
}

func newestStableRelease(releases []Release) *Release {
	var newest *Release
	for i := range releases {
		if releaseVersionKind(releases[i].TagName) != "stable" {
			continue
		}
		if newest == nil || commonversion.IsOlder(stripVersionPrefix(newest.TagName), stripVersionPrefix(releases[i].TagName)) {
			newest = &releases[i]
		}
	}
	return newest
}

func newestBetaChannelRelease(releases []Release) *Release {
	stable := newestStableRelease(releases)
	var beta *Release
	for i := range releases {
		kind := releaseVersionKind(releases[i].TagName)
		if kind != "beta-semver" && kind != "beta-timestamp" {
			continue
		}
		if beta == nil || betaReleaseOlder(*beta, releases[i]) {
			beta = &releases[i]
		}
	}
	if stable == nil {
		return beta
	}
	if beta == nil {
		return stable
	}
	stableAt, stableOK := releasePublishedAt(*stable)
	betaAt, betaOK := releasePublishedAt(*beta)
	if !stableOK || !betaOK || !betaAt.After(stableAt) {
		return stable
	}
	return beta
}

func betaReleaseOlder(a, b Release) bool {
	kindA, kindB := releaseVersionKind(a.TagName), releaseVersionKind(b.TagName)
	if kindA != kindB {
		atA, okA := releasePublishedAt(a)
		atB, okB := releasePublishedAt(b)
		return okB && (!okA || atB.After(atA))
	}
	versionA, versionB := stripVersionPrefix(a.TagName), stripVersionPrefix(b.TagName)
	if kindA == "beta-timestamp" {
		return strings.TrimSuffix(versionA, "-beta") < strings.TrimSuffix(versionB, "-beta")
	}
	return commonversion.IsOlder(strings.TrimSuffix(versionA, "-beta"), strings.TrimSuffix(versionB, "-beta"))
}

func newestPublishedRelease(releases []Release) *Release {
	var newest *Release
	for i := range releases {
		publishedAt, ok := releasePublishedAt(releases[i])
		if !ok {
			continue
		}
		if newest == nil {
			newest = &releases[i]
			continue
		}
		currentAt, currentOK := releasePublishedAt(*newest)
		if !currentOK || publishedAt.After(currentAt) {
			newest = &releases[i]
		}
	}
	return newest
}

func releaseIsNewer(candidate Release, currentVersion string, releases []Release, buildEpoch int64) bool {
	candidateTag := stripVersionPrefix(candidate.TagName)
	currentTag := stripVersionPrefix(currentVersion)
	candidateKind, currentKind := releaseVersionKind(candidate.TagName), releaseVersionKind(currentVersion)
	if candidateKind == "devel" {
		baseTime, ok := time.Time{}, false
		if currentKind != "devel" {
			baseTime, ok = currentReleasePublishedAt(currentVersion, releases)
		}
		if !ok && buildEpoch > 0 {
			baseTime = time.Unix(buildEpoch, 0).UTC()
			ok = true
		}
		candidateAt, candidateOK := releasePublishedAt(candidate)
		return ok && candidateOK && candidateAt.After(baseTime.Add(time.Hour))
	}
	if candidateTag == currentTag {
		return false
	}
	if candidateKind == currentKind {
		switch candidateKind {
		case "stable":
			return commonversion.IsOlder(currentTag, candidateTag)
		case "beta-semver":
			return commonversion.IsOlder(strings.TrimSuffix(currentTag, "-beta"), strings.TrimSuffix(candidateTag, "-beta"))
		case "beta-timestamp":
			return strings.TrimSuffix(currentTag, "-beta") < strings.TrimSuffix(candidateTag, "-beta")
		}
	}
	baseTime, ok := currentReleasePublishedAt(currentVersion, releases)
	if !ok && buildEpoch > 0 {
		baseTime = time.Unix(buildEpoch, 0).UTC()
		ok = true
	}
	candidateAt, candidateOK := releasePublishedAt(candidate)
	return ok && candidateOK && candidateAt.After(baseTime)
}

func currentReleasePublishedAt(currentVersion string, releases []Release) (time.Time, bool) {
	want := stripVersionPrefix(currentVersion)
	for _, release := range releases {
		if stripVersionPrefix(release.TagName) == want {
			return releasePublishedAt(release)
		}
	}
	return time.Time{}, false
}

func releasePublishedAt(release Release) (time.Time, bool) {
	published, err := time.Parse(time.RFC3339, release.PublishedAt)
	return published, err == nil
}

func stripVersionPrefix(version string) string {
	return strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
}

// DoUpdate downloads and verifies the release, then records readiness state
// before atomically replacing the installed executable. The caller restarts it.
func DoUpdate(ctx context.Context, release *Release, dataDir, currentVersion string, cacheDirs ...string) (retErr error) {
	return doUpdate(ctx, release, dataDir, currentVersion, nil, cacheDirs...)
}

// DoUpdateWithService stops, replaces, restarts, and supervises a service
// installation through the supplied service manager operations.
func DoUpdateWithService(ctx context.Context, release *Release, dataDir, currentVersion string, stopService, startService func() error) error {
	return DoUpdateWithServiceReporting(ctx, release, dataDir, currentVersion, stopService, startService, nil)
}

// DoUpdateWithServiceReporting is the Windows service updater with a callback
// for recording rollback audit events after the restored service starts.
func DoUpdateWithServiceReporting(ctx context.Context, release *Release, dataDir, currentVersion string, stopService, startService func() error, reportRollback func(UpdateRollback) error, cacheDirs ...string) error {
	if runtime.GOOS != "windows" {
		return errors.New("service-managed manual update workflow is only available on Windows")
	}
	if stopService == nil || startService == nil {
		return errors.New("service update requires stop and start operations")
	}
	return doUpdate(ctx, release, dataDir, currentVersion, &manualUpdateService{stop: stopService, start: startService, reportRollback: reportRollback}, cacheDirs...)
}

type manualUpdateService struct {
	stop           func() error
	start          func() error
	reportRollback func(UpdateRollback) error
}

func doUpdate(ctx context.Context, release *Release, dataDir, currentVersion string, service *manualUpdateService, cacheDirs ...string) (retErr error) {
	currentPath, err := executablePath()
	if err != nil {
		return fmt.Errorf("cannot resolve executable path: %w", err)
	}
	if err := validateManualUpdateTargetWithService(currentPath, service != nil); err != nil {
		return fmt.Errorf("validate manual update target: %w", err)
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
	tmpDir, err := paths.CreateCacheTempDir(updateCacheDir(cacheDirs))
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
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary update file: %w", err))
		}
	}()

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return errors.Join(fmt.Errorf("create update download request: %w", err), closeFileWithContext(tmpFile, "close update download file"))
	}
	dlReq.Header.Set("User-Agent", commonversion.ServerUserAgent())
	dlResp, err := httpretry.Do(ctx, client, dlReq, 3, time.Second, true)
	if err != nil {
		return errors.Join(fmt.Errorf("download update binary: %w", err), closeFileWithContext(tmpFile, "close update download file"))
	}
	defer func() {
		if err := dlResp.Body.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close downloaded response: %w", err))
		}
	}()
	if dlResp.StatusCode != http.StatusOK {
		return errors.Join(fmt.Errorf("download update binary returned HTTP %d", dlResp.StatusCode), closeFileWithContext(tmpFile, "close update download file"))
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, h), dlResp.Body); err != nil {
		return errors.Join(fmt.Errorf("write update download: %w", err), closeFileWithContext(tmpFile, "close update download file"))
	}
	if err := closeFileWithContext(tmpFile, "close temporary update file"); err != nil {
		return err
	}

	// Verify checksum before touching the running binary.
	actualSum := hex.EncodeToString(h.Sum(nil))
	if actualSum != expectedSum {
		return fmt.Errorf("checksum mismatch: expected %s got %s — aborting", expectedSum, actualSum)
	}

	replacement, err := os.CreateTemp(filepath.Dir(currentPath), ".ipgaze-update-*")
	if err != nil {
		return fmt.Errorf("create protected replacement file: %w", err)
	}
	replacementPath := replacement.Name()
	defer func() {
		if err := os.Remove(replacementPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary replacement file: %w", err))
		}
	}()
	source, err := os.Open(tmpPath)
	if err != nil {
		return errors.Join(fmt.Errorf("open verified update file: %w", err), closeFileWithContext(replacement, "close replacement file"))
	}
	_, copyErr := io.Copy(replacement, source)
	sourceCloseErr := source.Close()
	if err := errors.Join(copyErr, sourceCloseErr); err != nil {
		return errors.Join(fmt.Errorf("copy verified update into install directory: %w", err), closeFileWithContext(replacement, "close replacement file"))
	}
	if err := replacement.Chmod(0o755); err != nil {
		return errors.Join(fmt.Errorf("set replacement permissions: %w", err), closeFileWithContext(replacement, "close replacement file"))
	}
	if err := replacement.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync replacement file: %w", err), closeFileWithContext(replacement, "close replacement file"))
	}
	if err := closeFileWithContext(replacement, "close replacement file"); err != nil {
		return err
	}
	attemptedVersion := strings.TrimPrefix(release.TagName, "v")
	if service != nil {
		return installManualUpdateWithServiceReporting(dataDir, currentPath, currentVersion, attemptedVersion, func() error {
			return replaceBinaryWithService(currentPath, replacementPath, true)
		}, service.stop, service.start, service.reportRollback)
	}
	if err := preparePendingUpdateAttempt(dataDir, currentPath, currentVersion, attemptedVersion); err != nil {
		return fmt.Errorf("prepare update attempt: %w", err)
	}
	if err := replaceBinary(currentPath, replacementPath); err != nil {
		return fmt.Errorf("replace installed executable; pending recovery state was preserved: %w", err)
	}
	return nil
}

func closeFileWithContext(file *os.File, operation string) error {
	if err := file.Close(); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return nil
}

// StageUpdate downloads a verified release into dataDir/update for the root
// startup phase to install. The running executable is never modified here.
func StageUpdate(ctx context.Context, release *Release, dataDir string, cacheDirs ...string) (stagedVersion string, retErr error) {
	currentPath, err := executablePath()
	if err != nil {
		return "", err
	}
	if err := ensureNoPendingUpdate(currentPath); err != nil {
		return "", err
	}
	if len(release.TagName)+1 > 64 || !validUpdateVersionToken(release.TagName) {
		return "", errors.New("release tag is not a valid staged update selector")
	}
	if err := removeIfExists(filepath.Join(dataDir, "update", "ipgaze.new.version")); err != nil {
		return "", fmt.Errorf("remove previous update version selector: %w", err)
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
	tmpDir, err := paths.CreateCacheTempDir(updateCacheDir(cacheDirs))
	if err != nil {
		return "", err
	}
	defer func() {
		if err := os.RemoveAll(tmpDir); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary staged update directory: %w", err))
		}
	}()
	tmpBinary := updateCacheTempPath(tmpDir, "new")
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	response, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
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
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return "", err
	}
	for name, contents := range map[string][]byte{
		"ipgaze.sha256": []byte(actualSum + "\n"),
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
	version := normalizeReleaseTag(release.TagName)
	if err := os.WriteFile(filepath.Join(updateDir, "ipgaze.new.version"), []byte(release.TagName+"\n"), 0o600); err != nil {
		_ = os.RemoveAll(updateDir)
		return "", err
	}
	return version, nil
}

func ensureNoPendingUpdate(currentPath string) error {
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return ErrUpdatePending
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ApplyStagedUpdate verifies and installs a staged update. It returns false
// when no staged binary exists. On success it re-executes the new program.
func ApplyStagedUpdate(dataDir, currentVersion string, currentBuildEpoch int64, branch ...string) (bool, error) {
	return ApplyStagedUpdateWithAutoInstall(dataDir, currentVersion, currentBuildEpoch, false, branch...)
}

// ApplyStagedUpdateWithAutoInstall verifies and installs a staged update. When
// autoInstall is true, it persists the version pair for the new process before
// restarting so that process can send the installed-update notification.
func ApplyStagedUpdateWithAutoInstall(dataDir, currentVersion string, currentBuildEpoch int64, autoInstall bool, branch ...string) (bool, error) {
	updateDir := filepath.Join(dataDir, "update")
	if _, err := os.Lstat(filepath.Join(updateDir, "ipgaze.new")); errors.Is(err, os.ErrNotExist) {
		if cleanupErr := removeIfExists(filepath.Join(updateDir, "ipgaze.new.version")); cleanupErr != nil {
			return false, fmt.Errorf("remove orphaned update version selector: %w", cleanupErr)
		}
		return false, nil
	} else if err != nil {
		return false, err
	}
	stagedVersion := StagedVersion(dataDir)
	activeBranch := "stable"
	if len(branch) > 0 && branch[0] != "" {
		activeBranch = branch[0]
	}
	_, err := verifyStagedUpdate(dataDir, currentVersion, currentBuildEpoch)
	if err != nil {
		return false, errors.Join(err, removeStagedFiles(updateDir))
	}
	if stagedVersion == "" || stagedVersion != StagedVersion(dataDir) {
		return false, errors.Join(errors.New("staged update version changed during verification"), removeStagedFiles(updateDir))
	}
	if err := removeIfExists(filepath.Join(updateDir, stagedVersion+".ready")); err != nil {
		return false, errors.Join(fmt.Errorf("clear stale update readiness marker: %w", err), removeStagedFiles(updateDir))
	}
	currentPath, err := os.Executable()
	if err != nil {
		return false, errors.Join(err, removeStagedFiles(updateDir))
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return false, errors.Join(err, removeStagedFiles(updateDir))
	}
	if err := preparePendingUpdate(currentPath, currentVersion, stagedVersion, autoInstall); err != nil {
		return false, errors.Join(err, removeStagedFiles(updateDir))
	}
	replacementDir, err := createProtectedReplacementDir(currentPath)
	if err != nil {
		return false, errors.Join(err, clearPendingUpdate(currentPath, stagedVersion), removeStagedFiles(updateDir))
	}
	defer func() {
		if err := os.RemoveAll(replacementDir); err != nil {
			fmt.Fprintf(os.Stderr, "Updater: failed to remove temporary replacement directory: %v\n", err)
		}
	}()
	verifiedBinary, err := copyTrustedStagedBinary(dataDir, stagedVersion, currentVersion, currentBuildEpoch, replacementDir, activeBranch)
	if err != nil {
		return false, errors.Join(err, clearPendingUpdate(currentPath, stagedVersion), removeStagedFiles(updateDir))
	}
	if err := removeStagedFiles(updateDir); err != nil {
		return false, errors.Join(err, clearPendingUpdate(currentPath, stagedVersion))
	}
	if err := os.Setenv(updateAttemptEnv, stagedVersion); err != nil {
		return false, errors.Join(fmt.Errorf("set update attempt marker: %w", err), clearPendingUpdate(currentPath, stagedVersion))
	}
	if err := replaceBinary(currentPath, verifiedBinary); err != nil {
		return false, errors.Join(err, clearPendingUpdate(currentPath, stagedVersion), os.Unsetenv(updateAttemptEnv))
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
func MarkUpdateReady(dataDir, version string) (*InstalledUpdate, error) {
	currentPath, err := executablePath()
	if err != nil {
		return nil, err
	}
	pending, err := readPendingUpdate(currentPath)
	if err != nil {
		return nil, err
	}
	if pending.AttemptedVersion != version || strings.TrimSpace(os.Getenv(updateAttemptEnv)) != version {
		return nil, errors.New("update attempt marker does not match the pending candidate")
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return nil, err
	}
	if err := writePrivateMarker(filepath.Join(updateDir, version+".ready"), version); err != nil {
		return nil, err
	}
	if err := os.Unsetenv(updateAttemptEnv); err != nil {
		return nil, err
	}
	return &InstalledUpdate{PreviousVersion: pending.PreviousVersion, NewVersion: version}, nil
}

// FinalizeReadyUpdate removes the pending state after a per-user candidate has
// written its readiness marker. The installing user owns all update files.
func FinalizeReadyUpdate(dataDir, version string) (*InstalledUpdate, error) {
	currentPath, err := executablePath()
	if err != nil {
		return nil, fmt.Errorf("resolve executable path for update finalization: %w", err)
	}
	return finalizeReadyUpdateAt(dataDir, currentPath, version)
}

func finalizeReadyUpdateAt(dataDir, currentPath, version string) (*InstalledUpdate, error) {
	pending, err := readPendingUpdate(currentPath)
	if err != nil {
		return nil, fmt.Errorf("read pending update before finalization: %w", err)
	}
	if version == "" || pending.AttemptedVersion != version || pending.Attempt != version {
		return nil, errors.New("pending update does not match the ready candidate")
	}
	if !markerMatches(filepath.Join(dataDir, "update", version+".ready"), version) {
		return nil, errors.New("candidate readiness marker is missing or invalid")
	}
	if err := finalizePendingUpdate(dataDir, currentPath, version); err != nil {
		return nil, fmt.Errorf("finalize ready update: %w", err)
	}
	return &InstalledUpdate{PreviousVersion: pending.PreviousVersion, NewVersion: version}, nil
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

// ConsumePendingUpdateAttempt atomically consumes the one-shot marker that
// allows a pending candidate to start without entering recovery first.
func ConsumePendingUpdateAttempt(dataDir, currentVersion string) (bool, error) {
	currentPath, err := executablePath()
	if err != nil {
		return false, fmt.Errorf("resolve executable path for pending update attempt: %w", err)
	}
	return consumePendingUpdateAttemptAt(dataDir, currentPath, currentVersion)
}

// ValidateWindowsServiceUpdateStartup keeps a service from serving a candidate
// whose one-shot attempt was already consumed but which never became ready.
func ValidateWindowsServiceUpdateStartup(dataDir, currentVersion string, attemptConsumed bool) error {
	currentPath, err := executablePath()
	if err != nil {
		return fmt.Errorf("resolve executable path for Windows service update: %w", err)
	}
	return validatePendingServiceAttemptAt(dataDir, currentPath, currentVersion, attemptConsumed)
}

func validatePendingServiceAttemptAt(dataDir, currentPath, currentVersion string, attemptConsumed bool) error {
	pending, err := readPendingUpdate(currentPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending Windows service update: %w", err)
	}
	if pending.AttemptedVersion != currentVersion || pending.Attempt != currentVersion {
		return errors.New("windows service binary does not match the pending update")
	}
	if attemptConsumed {
		return nil
	}
	if markerMatches(filepath.Join(dataDir, "update", currentVersion+".ready"), currentVersion) {
		return nil
	}
	return errors.New("windows service update attempt was already consumed and is not ready")
}

// SuperviseManualUpdate waits for a user service manager to report readiness
// and finalizes or rolls back the pending manual update.
func SuperviseManualUpdate(dataDir, version string, stopService, startService func() error) error {
	if runtime.GOOS == "windows" {
		return errors.New("manual Windows service updates require the elevated SCM supervisor")
	}
	currentPath, err := executablePath()
	if err != nil {
		return fmt.Errorf("resolve executable path for update supervision: %w", err)
	}
	return superviseManualUpdateAt(dataDir, currentPath, version, 90*time.Second, 250*time.Millisecond, stopService, startService)
}

func installManualUpdateWithServiceReporting(dataDir, currentPath, previousVersion, attemptedVersion string, replace, stopService, startService func() error, reportRollback func(UpdateRollback) error) error {
	return installManualUpdateWithServiceAtReporting(dataDir, currentPath, previousVersion, attemptedVersion, 90*time.Second, 250*time.Millisecond, replace, stopService, startService, reportRollback)
}

func installManualUpdateWithServiceAt(dataDir, currentPath, previousVersion, attemptedVersion string, timeout, interval time.Duration, replace, stopService, startService func() error) error {
	return installManualUpdateWithServiceAtReporting(dataDir, currentPath, previousVersion, attemptedVersion, timeout, interval, replace, stopService, startService, nil)
}

func installManualUpdateWithServiceAtReporting(dataDir, currentPath, previousVersion, attemptedVersion string, timeout, interval time.Duration, replace, stopService, startService func() error, reportRollback func(UpdateRollback) error) error {
	if replace == nil || stopService == nil || startService == nil {
		return errors.New("manual service update requires replace, stop, and start operations")
	}
	if err := preparePendingUpdateAttempt(dataDir, currentPath, previousVersion, attemptedVersion); err != nil {
		return fmt.Errorf("prepare manual service update: %w", err)
	}
	if err := stopService(); err != nil {
		cleanupErr := clearPendingUpdateAttempt(dataDir, currentPath, attemptedVersion)
		return errors.Join(fmt.Errorf("stop service before update: %w", err), cleanupErr)
	}
	if err := replace(); err != nil {
		pending := pendingUpdate{
			PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, InstallPath: currentPath,
		}
		rollback, rollbackErr := rollbackPendingUpdateAtWithService(dataDir, currentPath, pending, true)
		var handoffErr error
		if rollbackErr == nil {
			handoffErr = restartWindowsServiceAfterRollback(dataDir, pending, rollback, startService, reportRollback)
		}
		return errors.Join(fmt.Errorf("replace installed executable: %w", err), rollbackErr, handoffErr)
	}
	if err := startService(); err != nil {
		stopErr := stopService()
		pending := pendingUpdate{
			PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, InstallPath: currentPath,
		}
		if stopErr != nil {
			rollbackErr := writeUpdateRollback(dataDir, failedUpdateRollback(pending, "service_stop_failed"))
			return errors.Join(fmt.Errorf("start updated service: %w", err), fmt.Errorf("stop failed service before rollback: %w", stopErr), rollbackErr)
		}
		rollback, rollbackErr := rollbackPendingUpdateAtWithService(dataDir, currentPath, pending, true)
		if rollbackErr != nil {
			return errors.Join(fmt.Errorf("start updated service: %w", err), rollbackErr)
		}
		handoffErr := restartWindowsServiceAfterRollback(dataDir, pending, rollback, startService, reportRollback)
		return errors.Join(fmt.Errorf("start updated service: %w", err), handoffErr)
	}
	return superviseManualUpdateAtWithServiceReporting(dataDir, currentPath, attemptedVersion, timeout, interval, stopService, startService, true, reportRollback)
}

func superviseManualUpdateAt(dataDir, currentPath, version string, timeout, interval time.Duration, stopService, startService func() error) error {
	return superviseManualUpdateAtWithService(dataDir, currentPath, version, timeout, interval, stopService, startService, false)
}

func superviseManualUpdateAtWithService(dataDir, currentPath, version string, timeout, interval time.Duration, stopService, startService func() error, windowsService bool) error {
	return superviseManualUpdateAtWithServiceReporting(dataDir, currentPath, version, timeout, interval, stopService, startService, windowsService, nil)
}

func superviseManualUpdateAtWithServiceReporting(dataDir, currentPath, version string, timeout, interval time.Duration, stopService, startService func() error, windowsService bool, reportRollback func(UpdateRollback) error) error {
	if stopService == nil || startService == nil {
		return errors.New("manual update supervision requires service stop and start operations")
	}
	pending, err := readPendingUpdate(currentPath)
	if err != nil {
		return fmt.Errorf("read pending manual update: %w", err)
	}
	if pending.AttemptedVersion != version {
		return errors.New("pending manual update version does not match the candidate")
	}
	readyPath := filepath.Join(dataDir, "update", version+".ready")
	deadline := time.Now().Add(timeout)
	for {
		if markerMatches(readyPath, version) {
			return finalizeManualUpdate(dataDir, currentPath, pending)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		wait := interval
		if wait > remaining {
			wait = remaining
		}
		time.Sleep(wait)
	}

	if err := stopService(); err != nil {
		rollback := failedUpdateRollback(pending, "service_stop_failed")
		return errors.Join(fmt.Errorf("stop service before update rollback: %w", err), writeUpdateRollback(dataDir, rollback))
	}
	if markerMatches(readyPath, version) {
		if err := finalizeManualUpdate(dataDir, currentPath, pending); err != nil {
			return err
		}
		return startService()
	}
	rollback, err := rollbackPendingUpdateAtWithService(dataDir, currentPath, pending, windowsService)
	if err != nil {
		return err
	}
	var handoffErr error
	if windowsService {
		handoffErr = restartWindowsServiceAfterRollback(dataDir, pending, rollback, startService, reportRollback)
	} else if err := startService(); err != nil {
		rollback := failedUpdateRollback(pending, "service_restart_failed")
		return errors.Join(fmt.Errorf("start service after update rollback: %w", err), writeUpdateRollback(dataDir, rollback))
	}
	return errors.Join(handoffErr, fmt.Errorf("update candidate %s did not become ready; previous version %s was restored", version, pending.PreviousVersion))
}

func restartWindowsServiceAfterRollback(dataDir string, pending pendingUpdate, rollback UpdateRollback, startService func() error, reportRollback func(UpdateRollback) error) error {
	markerErr := writeWindowsServiceRollbackMarker(dataDir, rollback)
	if err := startService(); err != nil {
		removeErr := RemoveWindowsServiceRollbackMarker(dataDir, pending.AttemptedVersion)
		failed := failedUpdateRollback(pending, "service_restart_failed")
		stateErr := writeUpdateRollback(dataDir, failed)
		var auditErr error
		if reportRollback != nil {
			auditErr = reportRollback(failed)
		}
		return errors.Join(markerErr, removeErr, fmt.Errorf("start restored service: %w", err), stateErr, auditErr)
	}
	var auditErr error
	if reportRollback != nil {
		auditErr = reportRollback(rollback)
	}
	return errors.Join(markerErr, auditErr)
}

func finalizeManualUpdate(dataDir, currentPath string, pending pendingUpdate) error {
	if err := finalizePendingUpdate(dataDir, currentPath, pending.AttemptedVersion); err != nil {
		return fmt.Errorf("finalize ready manual update: %w", err)
	}
	return nil
}

func failedUpdateRollback(pending pendingUpdate, reason string) UpdateRollback {
	return UpdateRollback{
		PreviousVersion:  pending.PreviousVersion,
		AttemptedVersion: pending.AttemptedVersion,
		FailureStage:     "rollback",
		Reason:           reason,
		RollbackFailed:   true,
	}
}

func consumePendingUpdateAttemptAt(dataDir, currentPath, currentVersion string) (bool, error) {
	if currentVersion == "" {
		return false, nil
	}
	pending, err := readPendingUpdate(currentPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read pending update attempt record: %w", err)
	}
	if pending.Attempt != currentVersion || pending.AttemptedVersion != currentVersion {
		return false, nil
	}
	updateDir := filepath.Join(dataDir, "update")
	attemptPath := filepath.Join(updateDir, currentVersion+".attempt")
	consumedPath := attemptPath + ".consumed"
	_, consumedErr := os.Lstat(consumedPath)
	consumedExists := consumedErr == nil
	if consumedErr != nil && !errors.Is(consumedErr, os.ErrNotExist) {
		return false, fmt.Errorf("inspect consumed update attempt marker: %w", consumedErr)
	}
	attemptFile, err := openAttemptMarkerNoFollow(attemptPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open pending update attempt marker: %w", err)
	}
	if consumedExists {
		closeErr := closeFileWithContext(attemptFile, "close recreated update attempt marker")
		return false, errors.Join(errors.New("pending update attempt marker was recreated after consumption"), closeErr)
	}
	contents, readErr := io.ReadAll(attemptFile)
	closeErr := attemptFile.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return false, fmt.Errorf("read pending update attempt marker: %w", err)
	}
	if strings.TrimSpace(string(contents)) != currentVersion {
		return false, errors.New("pending update attempt marker does not match the candidate")
	}
	if err := os.Rename(attemptPath, consumedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("consume pending update attempt marker: %w", err)
	}
	if err := os.Setenv(updateAttemptEnv, currentVersion); err != nil {
		return false, fmt.Errorf("set consumed update attempt environment marker: %w", err)
	}
	return true, nil
}

func recoverPendingUpdateAt(dataDir, currentPath, currentVersion string) (bool, error) {
	pending, err := readPendingUpdate(currentPath)
	if errors.Is(err, os.ErrNotExist) {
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
	_, err = rollbackPendingUpdateAt(dataDir, currentPath, pending)
	if err != nil {
		return false, err
	}
	log.Printf("update rollback started previous_version=%s attempted_version=%s failure_stage=readiness reason=candidate_not_ready", pending.PreviousVersion, pending.AttemptedVersion)
	if err := restartSelf(); err != nil {
		rollback := failedUpdateRollback(pending, "restored_binary_restart_failed")
		return false, errors.Join(fmt.Errorf("restart restored update binary: %w", err), writeUpdateRollback(dataDir, rollback))
	}
	return true, nil
}

func rollbackPendingUpdateAt(dataDir, currentPath string, pending pendingUpdate) (UpdateRollback, error) {
	return rollbackPendingUpdateAtWithService(dataDir, currentPath, pending, false)
}

func rollbackPendingUpdateAtWithService(dataDir, currentPath string, pending pendingUpdate, windowsService bool) (UpdateRollback, error) {
	rollback := UpdateRollback{
		PreviousVersion:  pending.PreviousVersion,
		AttemptedVersion: pending.AttemptedVersion,
		FailureStage:     "readiness",
		Reason:           "candidate_not_ready",
	}
	previousPath := currentPath + ".previous"
	info, err := os.Lstat(previousPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return rollback, recordRollbackFailure(dataDir, pending, rollback, errors.New("pending update backup is missing or invalid"))
	}
	restorePath := currentPath + ".rollback"
	if err := removeIfExists(restorePath); err != nil {
		return rollback, recordRollbackFailure(dataDir, pending, rollback, fmt.Errorf("remove stale update rollback file: %w", err))
	}
	if err := copyFileAtomic(previousPath, restorePath, info.Mode().Perm()); err != nil {
		return rollback, recordRollbackFailure(dataDir, pending, rollback, fmt.Errorf("prepare previous update binary: %w", err))
	}
	if err := replaceBinaryWithService(currentPath, restorePath, windowsService); err != nil {
		return rollback, recordRollbackFailure(dataDir, pending, rollback, fmt.Errorf("restore previous update binary: %w", err))
	}
	if err := os.Chmod(currentPath, info.Mode().Perm()); err != nil {
		return rollback, recordRollbackFailure(dataDir, pending, rollback, fmt.Errorf("restore previous update permissions: %w", err))
	}
	if err := writeUpdateRollback(dataDir, rollback); err != nil {
		return rollback, fmt.Errorf("persist update rollback result: %w", err)
	}
	if err := clearPendingUpdateAttempt(dataDir, currentPath, pending.AttemptedVersion); err != nil {
		failed := failedUpdateRollback(pending, "rollback_state_cleanup_failed")
		return rollback, errors.Join(fmt.Errorf("clear rolled back update state: %w", err), writeUpdateRollback(dataDir, failed))
	}
	return rollback, nil
}

func recordRollbackFailure(dataDir string, pending pendingUpdate, rollback UpdateRollback, cause error) error {
	failed := failedUpdateRollback(pending, "restore_failed")
	return errors.Join(cause, writeUpdateRollback(dataDir, failed))
}

func writeUpdateRollback(dataDir string, rollback UpdateRollback) error {
	contents, err := json.Marshal(rollback)
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, "update_rollback.json")
	if err := writePrivateFile(path, contents); err != nil {
		return fmt.Errorf("persist update rollback result: %w", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return fmt.Errorf("make update rollback result readable after privilege drop: %w", err)
	}
	return nil
}

// TakeUpdateRollback reads and removes the one-time rollback result.
func TakeUpdateRollback(dataDir string) (*UpdateRollback, error) {
	path := filepath.Join(dataDir, "update_rollback.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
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

// TakeWindowsServiceRollbackMarker consumes one rollback notification left for
// the Windows service account after the elevated updater restored the binary.
func ReadWindowsServiceRollbackMarker(dataDir string) (*UpdateRollback, error) {
	updateDir := filepath.Join(dataDir, "update")
	entries, err := os.ReadDir(updateDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var marker string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".rolled_back") {
			if marker != "" {
				return nil, errors.New("multiple Windows update rollback markers are present")
			}
			marker = filepath.Join(updateDir, entry.Name())
		}
	}
	if marker == "" {
		return nil, nil
	}
	file, err := openAttemptMarkerNoFollow(marker)
	if err != nil {
		return nil, err
	}
	contents, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	var rollback UpdateRollback
	if err := json.Unmarshal(contents, &rollback); err != nil {
		return nil, err
	}
	if rollback.PreviousVersion == "" || rollback.AttemptedVersion == "" || rollback.FailureStage == "" || rollback.Reason == "" || rollback.RollbackFailed {
		return nil, errors.New("windows update rollback marker is incomplete")
	}
	if !validUpdateVersionToken(rollback.AttemptedVersion) {
		return nil, errors.New("windows update rollback marker has an invalid version")
	}
	if filepath.Base(marker) != rollback.AttemptedVersion+".rolled_back" {
		return nil, errors.New("windows update rollback marker version does not match its contents")
	}
	return &rollback, nil
}

// RemoveWindowsServiceRollbackMarker acknowledges a notification attempt.
func RemoveWindowsServiceRollbackMarker(dataDir, attemptedVersion string) error {
	if !validUpdateVersionToken(attemptedVersion) {
		return errors.New("windows update rollback marker has an invalid version")
	}
	path := filepath.Join(dataDir, "update", attemptedVersion+".rolled_back")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return nil
}

func writeWindowsServiceRollbackMarker(dataDir string, rollback UpdateRollback) error {
	if !validUpdateVersionToken(rollback.AttemptedVersion) {
		return errors.New("windows update rollback marker has an invalid version")
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return err
	}
	contents, err := json.Marshal(rollback)
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, rollback.AttemptedVersion+".rolled_back")
	if err := writePrivateFile(path, contents); err != nil {
		return err
	}
	if err := setWindowsServiceUpdateMarkerOwner(path); err != nil {
		return errors.Join(err, removeIfExists(path))
	}
	return nil
}

func validUpdateVersionToken(version string) bool {
	if version == "" || len(version) > 128 {
		return false
	}
	for _, char := range version {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '.' && char != '-' && char != '+' {
			return false
		}
	}
	return version != "." && version != ".."
}

func normalizeReleaseTag(tag string) string {
	return strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
}

func preparePendingUpdate(currentPath, previousVersion, attemptedVersion string, autoInstall bool) error {
	if _, err := os.Lstat(currentPath + ".update-pending.json"); err == nil {
		return errors.New("a previous update is still pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	info, err := os.Stat(currentPath)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("installed update target is not a regular file")
	}
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return errors.New("previous update backup exists without pending state")
	} else if !errors.Is(err, os.ErrNotExist) {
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

func preparePendingUpdateAttempt(dataDir, currentPath, previousVersion, attemptedVersion string) error {
	if attemptedVersion == "" {
		return errors.New("pending update attempt version is empty")
	}
	if err := ensureNoPendingUpdate(currentPath); err != nil {
		return fmt.Errorf("check for an existing update before clearing readiness: %w", err)
	}
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return errors.New("previous update backup exists without pending state")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect previous update backup before clearing readiness: %w", err)
	}
	if err := removeIfExists(filepath.Join(dataDir, "update", attemptedVersion+".ready")); err != nil {
		return fmt.Errorf("clear stale update readiness marker: %w", err)
	}
	if err := preparePendingUpdate(currentPath, previousVersion, attemptedVersion, false); err != nil {
		return fmt.Errorf("prepare pending update record: %w", err)
	}
	pending, err := readPendingUpdate(currentPath)
	if err != nil {
		return errors.Join(fmt.Errorf("read pending update record after preparation: %w", err), clearPendingUpdateAttempt(dataDir, currentPath, attemptedVersion))
	}
	pending.Attempt = attemptedVersion
	contents, err := json.Marshal(pending)
	if err == nil {
		err = writePrivateFile(currentPath+".update-pending.json", contents)
	}
	if err == nil {
		err = writeAttemptMarker(dataDir, attemptedVersion)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("prepare pending update attempt: %w", err), clearPendingUpdateAttempt(dataDir, currentPath, attemptedVersion))
	}
	return nil
}

func clearPendingUpdateAttempt(dataDir, currentPath, version string) error {
	var cleanupErrs []error
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		if err := removeIfExists(filepath.Join(dataDir, "update", version+suffix)); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	cleanupErrs = append(cleanupErrs, clearPendingUpdate(currentPath, version))
	return errors.Join(cleanupErrs...)
}

func readPendingUpdate(currentPath string) (pendingUpdate, error) {
	path := currentPath + ".update-pending.json"
	file, err := openRegularFileNoFollow(path)
	if err != nil {
		return pendingUpdate{}, fmt.Errorf("open pending update record: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return pendingUpdate{}, errors.Join(fmt.Errorf("inspect pending update record: %w", err), closeFileWithContext(file, "close pending update record"))
	}
	if !pendingRecordModeIsPrivate(info) {
		return pendingUpdate{}, errors.Join(errors.New("pending update record is not a private regular file"), closeFileWithContext(file, "close pending update record"))
	}
	contents, err := io.ReadAll(file)
	closeErr := closeFileWithContext(file, "close pending update record")
	if err := errors.Join(err, closeErr); err != nil {
		return pendingUpdate{}, fmt.Errorf("read pending update record: %w", err)
	}
	var pending pendingUpdate
	if err := json.Unmarshal(contents, &pending); err != nil {
		return pendingUpdate{}, fmt.Errorf("decode pending update record: %w", err)
	}
	if pending.PreviousVersion == "" || pending.AttemptedVersion == "" || pending.InstallPath != currentPath || pending.Attempt != "" && pending.Attempt != pending.AttemptedVersion {
		return pendingUpdate{}, errors.New("pending update record is invalid")
	}
	return pending, nil
}

func finalizePendingUpdate(dataDir, currentPath, version string) error {
	if err := os.Remove(currentPath + ".update-pending.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(currentPath + ".previous"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := removeIfExists(filepath.Join(dataDir, "update", version+".ready")); err != nil {
		return err
	}
	for _, suffix := range []string{".attempt", ".attempt.consumed"} {
		if err := removeIfExists(filepath.Join(dataDir, "update", version+suffix)); err != nil {
			return err
		}
	}
	return nil
}

func clearPendingUpdate(currentPath, version string) error {
	return errors.Join(removeIfExists(currentPath+".update-pending.json"), removeIfExists(currentPath+".previous"))
}

func removeStagedFiles(updateDir string) error {
	var errs []error
	for _, name := range []string{"ipgaze.new", "ipgaze.sha256", "ipgaze.new.version"} {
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
	return replacePrivateFile(tempPath, path)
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
	if errors.Is(err, os.ErrNotExist) {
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
	if errors.Is(err, os.ErrNotExist) {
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
func copyTrustedStagedBinary(dataDir, version, currentVersion string, currentBuildEpoch int64, replacementDir string, branch ...string) (string, error) {
	activeBranch := "stable"
	if len(branch) > 0 && branch[0] != "" {
		activeBranch = branch[0]
	}
	selectorPath := filepath.Join(dataDir, "update", "ipgaze.new.version")
	selector, err := readStagedUpdateFileNoFollow(selectorPath, 65)
	if err != nil || len(selector) > 64 || len(selector) < 2 || selector[len(selector)-1] != '\n' || strings.Contains(string(selector[:len(selector)-1]), "\n") || normalizeReleaseTag(string(selector[:len(selector)-1])) != normalizeReleaseTag(version) {
		return "", errors.New("cannot read a valid staged update version selector")
	}
	selectedTag := string(selector[:len(selector)-1])
	if !validUpdateVersionToken(selectedTag) {
		return "", errors.New("staged update version selector is invalid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiRequestTimeout*2)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, githubReleaseByTag+url.PathEscape(selectedTag), nil)
	if err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	request.Header.Set("Accept", "application/vnd.github.v3+json")
	request.Header.Set("User-Agent", commonversion.ServerUserAgent())
	client := tor.NewHTTPClient(apiRequestTimeout)
	response, err := httpretry.Do(ctx, client, request, 3, time.Second, true)
	if err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("cannot verify staged update against published release")
	}
	var release Release
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&release); err != nil {
		return "", errors.New("cannot verify staged update against published release")
	}
	if normalizeReleaseTag(release.TagName) != normalizeReleaseTag(version) || !matchesBranch(release, activeBranch) {
		return "", errors.New("staged update version is not a published release")
	}
	if !isNewerVersion(version, currentVersion, []string{version, release.PublishedAt}, currentBuildEpoch) {
		return "", errors.New("staged update version is not newer than the running version")
	}
	expected, err := fetchExpectedChecksum(ctx, client, &release, getBinaryName())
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
	path := filepath.Join(dataDir, "update", "ipgaze.new.version")
	contents, err := readStagedUpdateFileNoFollow(path, 65)
	if err != nil || len(contents) > 64 || len(contents) < 2 || contents[len(contents)-1] != '\n' || strings.Contains(string(contents[:len(contents)-1]), "\n") {
		return ""
	}
	version := string(contents[:len(contents)-1])
	if !validUpdateVersionToken(version) {
		return ""
	}
	return normalizeReleaseTag(version)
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
	version := StagedVersion(dataDir)
	if version == "" {
		return "", fmt.Errorf("staged version %q is not newer than %q", version, currentVersion)
	}
	if version != "devel" && currentVersion != "devel" && !isNewerVersion(version, currentVersion, []string{version}, currentBuildEpoch) {
		return "", fmt.Errorf("staged version %q is not newer than %q", version, currentVersion)
	}
	if err := validateStagedUpdateFileNoFollow(filepath.Join(updateDir, "ipgaze.sha256")); err != nil {
		return "", err
	}
	if err := validateStagedUpdateFileNoFollow(newBinary); err != nil {
		return "", err
	}
	return newBinary, nil
}

func validateStagedUpdateFileNoFollow(path string) error {
	file, err := openStagedUpdateFileNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("staged update is not a regular file")
	}
	return nil
}

func readStagedUpdateFileNoFollow(path string, limit int64) ([]byte, error) {
	file, err := openStagedUpdateFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, limit))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	return contents, nil
}

func isNewerVersion(candidate, current string, versionLines []string, currentBuildEpoch int64) bool {
	candidate = normalizeReleaseTag(candidate)
	current = normalizeReleaseTag(current)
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
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())
	resp, err := httpretry.Do(ctx, client, req, 3, time.Second, true)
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
			i += skipUpdateCommandArgs(args, i+1)
			continue
		}
		if strings.HasPrefix(arg, "--update=") || strings.HasPrefix(arg, "-update=") {
			if strings.TrimPrefix(strings.TrimPrefix(arg, "--update="), "-update=") == "branch" {
				if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
				}
			}
			continue
		}
		if arg == "--maintenance" || arg == "-maintenance" {
			if i+1 < len(args) && args[i+1] == "update" {
				i += 1 + skipUpdateCommandArgs(args, i+2)
				continue
			}
		}
		if strings.HasPrefix(arg, "--maintenance=") || strings.HasPrefix(arg, "-maintenance=") {
			if strings.TrimPrefix(strings.TrimPrefix(arg, "--maintenance="), "-maintenance=") == "update" {
				i += skipUpdateCommandArgs(args, i+1)
				continue
			}
		}
		result = append(result, arg)
	}
	return result
}

func skipUpdateCommandArgs(args []string, start int) int {
	if start >= len(args) || strings.HasPrefix(args[start], "-") {
		return 0
	}
	if args[start] == "branch" && start+1 < len(args) && !strings.HasPrefix(args[start+1], "-") {
		return 2
	}
	return 1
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
