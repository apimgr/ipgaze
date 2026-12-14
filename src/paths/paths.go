package paths

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Organization name for directory structure
	OrgName = "apimgr"
	// internalName is the frozen internal project name used for default paths.
	internalName = "ipgaze"
)

// Directories holds the application directories
type Directories struct {
	Config   string
	Data     string
	Logs     string
	Cache    string
	PID      string
	SSL      string
	Security string
	DB       string
	Backup   string
}

// startedElevated is captured ONCE at package initialization, BEFORE any
// privilege drop, and never re-evaluated. After the startup sequence drops
// privileges geteuid() changes, but the directory mode (system vs user) must
// not — see AI.md PART 8 "Directory mode is locked at process start".
var startedElevated = detectElevated()
var privatePathWarnings sync.Map
var resolvedAppPaths sync.Map

type ownedPathResolution struct {
	target string
	exists bool
	err    error
}

func resolveOwnedPath(path string) (string, bool, error) {
	current, err := filepath.Abs(path)
	if err != nil {
		return "", false, err
	}
	visited := make(map[string]struct{})
	var missing []string
	for {
		current = filepath.Clean(current)
		if _, exists := visited[current]; exists {
			return "", false, fmt.Errorf("symlink loop")
		}
		visited[current] = struct{}{}
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			parent := filepath.Dir(current)
			if parent == current {
				return current, false, nil
			}
			missing = append(missing, filepath.Base(current))
			current = parent
			continue
		}
		if err != nil {
			return "", false, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(current)
			if err != nil {
				return "", false, err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(current), target)
			}
			current = target
			continue
		}
		target, err := filepath.EvalSymlinks(current)
		if err != nil {
			return "", false, err
		}
		for i := len(missing) - 1; i >= 0; i-- {
			target = filepath.Join(target, missing[i])
		}
		return target, len(missing) == 0, nil
	}
}

func resolveOwnedPathOnce(path string) (string, bool, error, bool) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", false, err, false
	}
	key := filepath.Clean(absolute)
	if cached, ok := resolvedAppPaths.Load(key); ok {
		resolution := cached.(ownedPathResolution)
		return resolution.target, resolution.exists, resolution.err, false
	}
	target, exists, resolveErr := resolveOwnedPath(key)
	resolution := ownedPathResolution{target: target, exists: exists, err: resolveErr}
	cached, loaded := resolvedAppPaths.LoadOrStore(key, resolution)
	if loaded {
		resolution = cached.(ownedPathResolution)
	}
	return resolution.target, resolution.exists, resolution.err, !loaded
}

// ResolveAppFile resolves and caches an app-owned file path for this process.
// Missing targets remain valid paths so the application can create them.
func ResolveAppFile(path string) (string, error) {
	target, _, err, first := resolveOwnedPathOnce(path)
	if err != nil {
		return "", fmt.Errorf("resolve app file path %s: %w", path, err)
	}
	if first && filepath.Clean(target) != filepath.Clean(path) {
		log.Printf("INFO: resolved app file path %s -> %s", path, target)
	}
	return target, nil
}

// ResolveDirectories resolves every app-owned path once before startup uses
// it, preserving symlink targets as the paths consumed by later phases.
func ResolveDirectories(dirs Directories) (Directories, error) {
	paths := []*struct {
		name  string
		value *string
	}{
		{"config", &dirs.Config}, {"data", &dirs.Data}, {"logs", &dirs.Logs},
		{"cache", &dirs.Cache}, {"pid", &dirs.PID}, {"ssl", &dirs.SSL},
		{"security", &dirs.Security}, {"database", &dirs.DB}, {"backup", &dirs.Backup},
	}
	for _, item := range paths {
		if *item.value == "" {
			continue
		}
		original := *item.value
		target, _, err, first := resolveOwnedPathOnce(original)
		if err != nil {
			return dirs, fmt.Errorf("resolve %s path %s: %w", item.name, original, err)
		}
		if first && filepath.Clean(target) != filepath.Clean(original) {
			log.Printf("INFO: resolved %s path %s -> %s", item.name, original, target)
		}
		*item.value = target
	}
	return dirs, nil
}

// PrivateSubdirectories returns nested app directories whose symlinks need
// their own resolution and repair because recursive tree walks skip links.
func PrivateSubdirectories(dataDir string) []string {
	return []string{
		filepath.Join(dataDir, "security", "geoip"),
		filepath.Join(dataDir, "security", "blocklists"),
		filepath.Join(dataDir, "security", "threat"),
		filepath.Join(dataDir, "security", "cve"),
		filepath.Join(dataDir, "security", "trivy"),
		filepath.Join(dataDir, "tor", "site"),
		filepath.Join(dataDir, "tor", "vanity"),
	}
}

func warnPrivatePathOnce(path, message string) {
	if _, loaded := privatePathWarnings.LoadOrStore(filepath.Clean(path), struct{}{}); !loaded {
		log.Printf("WARN: %s: %s", path, message)
	}
}

// StartedElevated reports the privilege state captured before any privilege drop.
func StartedElevated() bool { return startedElevated }

// detectElevated reports whether the process started with administrative
// privileges. Windows has no effective UID, so membership in the machine's own
// domain is used as the administrative heuristic.
func detectElevated() bool {
	if runtime.GOOS == "windows" {
		return isRunningAsWindowsService() || isWindowsAdministrator()
	}
	return os.Geteuid() == 0
}

// isElevated returns the locked-at-startup elevation state, honoring the
// testForceNonRoot override used by unit tests.
func isElevated() bool {
	if testForceNonRoot {
		return false
	}
	return startedElevated
}

// ownExeName returns the installed name of this process, including when an
// operator has renamed the binary.
func ownExeName() string {
	exe, err := os.Executable()
	if err != nil {
		return internalName
	}
	return filepath.Base(exe)
}

func projectTempRunsDir() (string, error) {
	root := os.Getenv("PROJECT_TMP_DIR")
	if root == "" {
		base := os.Getenv("TMPDIR")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home directory for temp root: %w", err)
			}
			base = filepath.Join(home, ".local", "tmp")
		}
		root = filepath.Join(base, OrgName, internalName)
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve project temp root: %w", err)
	}
	return filepath.Join(root, "runs"), nil
}

// ProjectTempRunsDir returns the stable project-scoped temporary run directory.
func ProjectTempRunsDir() (string, error) {
	return projectTempRunsDir()
}

// CreateProjectTempDir creates an owner-only run directory under the stable
// project-scoped temporary root.
func CreateProjectTempDir() (string, error) {
	runs, err := projectTempRunsDir()
	if err != nil {
		return "", err
	}
	root := filepath.Dir(runs)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fmt.Errorf("create project temp root: %w", err)
	}
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return "", fmt.Errorf("create project run directory: %w", err)
	}
	dir, err := os.MkdirTemp(runs, internalName+"-")
	if err != nil {
		return "", fmt.Errorf("create project temp directory: %w", err)
	}
	return dir, nil
}

// CleanupProjectTempFiles removes regular temporary files older than maxAge
// under the app's own runs directory without following symlinks.
func CleanupProjectTempFiles(now time.Time, maxAge time.Duration) (uint64, error) {
	if maxAge <= 0 {
		return 0, fmt.Errorf("project temp cleanup age must be positive")
	}
	runs, err := projectTempRunsDir()
	if err != nil {
		return 0, err
	}
	rootInfo, err := os.Lstat(filepath.Dir(runs))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("inspect project temp root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return 0, fmt.Errorf("project temp root is not a real directory")
	}
	runsInfo, err := os.Lstat(runs)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("inspect project temp runs directory: %w", err)
	}
	if runsInfo.Mode()&os.ModeSymlink != 0 || !runsInfo.IsDir() {
		return 0, fmt.Errorf("project temp runs path is not a real directory")
	}
	cutoff := now.Add(-maxAge)
	var freed uint64
	err = filepath.WalkDir(runs, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		freed += uint64(info.Size())
		return nil
	})
	if err != nil {
		return freed, fmt.Errorf("clean project temp files: %w", err)
	}
	return freed, nil
}

// dirPermFor returns the directory permission for the given mode:
// 0755 for a system (root) process, 0700 for a user process.
// AI.md PART 8 "Directory Validation Rules".
func dirPermFor(isRoot bool) os.FileMode {
	if isRoot {
		return 0o755
	}
	return 0o700
}

// filePermFor returns the file permission for the given mode:
// 0644 for a system (root) process, 0600 for a user process.
// AI.md PART 8 "Directory Validation Rules".
func filePermFor(isRoot bool) os.FileMode {
	if isRoot {
		return 0o644
	}
	return 0o600
}

// cachedDirectories memoizes GetDirectories so repeat calls across the process
// lifetime can never diverge, even after a privilege drop.
var (
	cachedDirectories     Directories
	cachedDirectoriesOnce sync.Once
)

// GetDirectories returns OS-specific directories
// Uses {org}/{name} structure: /etc/apimgr/ipgaze/, ~/.config/apimgr/ipgaze/
// The result is resolved once and cached for the process lifetime.
func GetDirectories() Directories {
	cachedDirectoriesOnce.Do(func() {
		cachedDirectories = GetAllDirs(internalName)
	})
	return cachedDirectories
}

// resetDirectoriesCache clears the memoized GetDirectories result.
// It is only intended for use in unit tests that change the ambient
// environment between resolutions.
func resetDirectoriesCache() {
	cachedDirectories = Directories{}
	cachedDirectoriesOnce = sync.Once{}
	resolvedAppPaths = sync.Map{}
}

// GetAllDirs returns all OS-specific directories for a project
func GetAllDirs(projectName string) Directories {
	configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir := GetFullDirs(projectName)
	return Directories{
		Config:   configDir,
		Data:     dataDir,
		Logs:     logsDir,
		Cache:    cacheDir,
		PID:      pidFile,
		SSL:      sslDir,
		Security: securityDir,
		DB:       dbDir,
		Backup:   backupDir,
	}
}

// testForceNonContainer overrides container detection when set to true.
// It is only intended for use in unit tests.
var testForceNonContainer bool

// testForceNonRoot overrides root detection when set to true.
// It is only intended for use in unit tests.
var testForceNonRoot bool

// GetFullDirs returns all OS-specific directories based on privileges
// Uses {org}/{name} structure per PART 4 spec
func GetFullDirs(projectName string) (configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir string) {
	return getFullDirs(projectName, true)
}

func getFullDirs(projectName string, applyEnvironment bool) (configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir string) {
	// DATABASE_DIR/BACKUP_DIR are applied whenever directories are resolved,
	// so runtime consumers use the configured environment overrides.
	if applyEnvironment {
		defer func() {
			if envDB := os.Getenv("DATABASE_DIR"); envDB != "" {
				dbDir = envDB
			}
			if envBackup := os.Getenv("BACKUP_DIR"); envBackup != "" {
				backupDir = envBackup
			}
		}()
	}

	// Check for container environment first
	if !testForceNonContainer && IsRunningInContainer() {
		// Docker paths per PART 4: /config/{project_name}/, /data/{project_name}/
		configDir = "/config/" + projectName
		dataDir = "/data/" + projectName
		logsDir = "/data/log/" + projectName
		cacheDir = "/data/" + projectName + "/cache"
		pidFile = ""
		sslDir = "/config/" + projectName + "/ssl"
		securityDir = "/data/" + projectName + "/security"
		dbDir = "/data/db/sqlite"
		backupDir = "/data/backups/" + projectName
		return
	}

	// Elevation is locked at process start, never re-derived from the live EUID.
	if isElevated() {
		configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir = rootDirs(runtime.GOOS, projectName)
	} else {
		var homeDir string
		currentUser, err := user.Current()
		if err == nil {
			homeDir = currentUser.HomeDir
		} else {
			homeDir = os.Getenv("HOME")
			if homeDir == "" {
				homeDir = os.Getenv("USERPROFILE")
			}
		}
		configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir = userDirs(runtime.GOOS, projectName, homeDir)
	}

	return
}

// rootDirs returns OS-specific directories for a privileged (root/admin) process.
func rootDirs(goos, projectName string) (configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir string) {
	switch goos {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = "C:\\ProgramData"
		}
		base := filepath.Join(programData, OrgName, projectName)
		configDir = filepath.Join(base, "config")
		dataDir = filepath.Join(base, "data")
		logsDir = filepath.Join(base, "logs")
		cacheDir = filepath.Join(base, "cache")
		pidFile = filepath.Join(base, projectName+".pid")
		sslDir = filepath.Join(base, "ssl")
		securityDir = filepath.Join(base, "data", "security")
		dbDir = filepath.Join(dataDir, "db")
	case "darwin":
		// macOS root per PART 4: /Library/Application Support/{org}/{project}/
		libSupport := filepath.Join("/Library/Application Support", OrgName, projectName)
		configDir = libSupport
		dataDir = filepath.Join(libSupport, "data")
		logsDir = filepath.Join("/Library/Logs", OrgName, projectName)
		cacheDir = filepath.Join("/Library/Caches", OrgName, projectName)
		pidFile = filepath.Join("/var/run", OrgName, projectName, projectName+".pid")
		sslDir = filepath.Join(libSupport, "ssl")
		securityDir = filepath.Join(libSupport, "data", "security")
		dbDir = filepath.Join(libSupport, "data", "db")
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		// BSD root per PART 4: /usr/local/etc/{org}/{project}/
		configDir = filepath.Join("/usr/local/etc", OrgName, projectName)
		dataDir = filepath.Join("/var/db", OrgName, projectName)
		logsDir = filepath.Join("/var/log", OrgName, projectName)
		cacheDir = filepath.Join("/var/cache", OrgName, projectName)
		pidFile = filepath.Join("/var/run", OrgName, projectName, projectName+".pid")
		sslDir = filepath.Join("/usr/local/etc", OrgName, projectName, "ssl")
		securityDir = filepath.Join("/var/db", OrgName, projectName, "security")
		dbDir = filepath.Join("/var/db", OrgName, projectName, "db")
	default:
		// Linux root per PART 4
		configDir = filepath.Join("/etc", OrgName, projectName)
		dataDir = filepath.Join("/var/lib", OrgName, projectName)
		logsDir = filepath.Join("/var/log", OrgName, projectName)
		cacheDir = filepath.Join("/var/cache", OrgName, projectName)
		pidFile = filepath.Join("/var/run", OrgName, projectName, projectName+".pid")
		sslDir = filepath.Join("/etc", OrgName, projectName, "ssl")
		securityDir = filepath.Join("/var/lib", OrgName, projectName, "security")
		dbDir = filepath.Join("/var/lib", OrgName, projectName, "db")
	}
	// AI.md PART 8: prefer the system backup dir when writable. In system mode
	// the fallback is always {data_dir}/backup — never a $HOME-derived path,
	// because a service account's HOME points at the data dir.
	backupDir = preferSystemBackupDir(goos, projectName, filepath.Join(dataDir, "backup"))
	return
}

// systemBackupDir returns the system-level backup directory for the given OS.
// Linux: /mnt/Backups/{org}/{name}; macOS: /Library/Backups/{org}/{name};
// BSD: /var/backups/{org}/{name}; Windows: %ProgramData%\Backups\{org}\{name}.
func systemBackupDir(goos, projectName string) string {
	switch goos {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = "C:\\ProgramData"
		}
		return filepath.Join(programData, "Backups", OrgName, projectName)
	case "darwin":
		return filepath.Join("/Library/Backups", OrgName, projectName)
	case "freebsd", "openbsd", "netbsd", "dragonfly":
		return filepath.Join("/var/backups", OrgName, projectName)
	// linux
	default:
		return filepath.Join("/mnt/Backups", OrgName, projectName)
	}
}

// preferSystemBackupDir returns the system backup directory when it is
// writable, otherwise the caller's mode-appropriate fallback.
func preferSystemBackupDir(goos, projectName, fallback string) string {
	return backupDirOrFallback(systemBackupDir(goos, projectName), fallback)
}

// backupDirOrFallback returns sysBackup when it is writable, else fallback.
func backupDirOrFallback(sysBackup, fallback string) string {
	if isWritable(sysBackup) {
		return sysBackup
	}
	return fallback
}

// isWritable reports whether path can be created and written to, by probing
// its parent directory with a uniquely named temporary file.
func isWritable(path string) bool {
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return false
	}
	f, err := os.CreateTemp(parent, ".write_test_*")
	if err != nil {
		return false
	}
	testFile := f.Name()
	if err := f.Close(); err != nil {
		if removeErr := os.Remove(testFile); removeErr != nil {
			log.Printf("WARN: remove backup directory write probe %s: %v", testFile, removeErr)
		}
		return false
	}
	return os.Remove(testFile) == nil
}

// userDirs returns OS-specific directories for an unprivileged user process.
func userDirs(goos, projectName, homeDir string) (configDir, dataDir, logsDir, cacheDir, pidFile, sslDir, securityDir, dbDir, backupDir string) {
	// userBackup holds the user-mode backup path used as the fallback when the
	// system backup dir is not writable.
	var userBackup string
	switch goos {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(homeDir, "AppData", "Roaming")
		}
		localAppData := os.Getenv("LOCALAPPDATA")
		if localAppData == "" {
			localAppData = filepath.Join(homeDir, "AppData", "Local")
		}
		configDir = filepath.Join(appData, OrgName, projectName)
		dataDir = filepath.Join(localAppData, OrgName, projectName)
		logsDir = filepath.Join(localAppData, OrgName, projectName, "logs")
		cacheDir = filepath.Join(localAppData, OrgName, projectName, "cache")
		pidFile = filepath.Join(localAppData, OrgName, projectName, projectName+".pid")
		sslDir = filepath.Join(appData, OrgName, projectName, "ssl")
		securityDir = filepath.Join(localAppData, OrgName, projectName, "security")
		dbDir = filepath.Join(localAppData, OrgName, projectName, "db")
		userBackup = filepath.Join(localAppData, "Backups", OrgName, projectName)
	case "darwin":
		// macOS user per PART 4: ~/Library/Application Support/{org}/{project}/
		libSupport := filepath.Join(homeDir, "Library", "Application Support", OrgName, projectName)
		configDir = libSupport
		dataDir = libSupport
		logsDir = filepath.Join(homeDir, "Library", "Logs", OrgName, projectName)
		cacheDir = filepath.Join(homeDir, "Library", "Caches", OrgName, projectName)
		pidFile = filepath.Join(libSupport, projectName+".pid")
		sslDir = filepath.Join(libSupport, "ssl")
		securityDir = filepath.Join(libSupport, "security")
		dbDir = filepath.Join(libSupport, "db")
		// Per PART 4: ~/Library/Backups/{org}/{project}/
		userBackup = filepath.Join(homeDir, "Library", "Backups", OrgName, projectName)
	// Linux, BSD (user) — per PART 4 XDG paths
	default:
		xdgConfig := os.Getenv("XDG_CONFIG_HOME")
		if xdgConfig == "" {
			xdgConfig = filepath.Join(homeDir, ".config")
		}
		xdgData := os.Getenv("XDG_DATA_HOME")
		if xdgData == "" {
			xdgData = filepath.Join(homeDir, ".local", "share")
		}
		xdgCache := os.Getenv("XDG_CACHE_HOME")
		if xdgCache == "" {
			xdgCache = filepath.Join(homeDir, ".cache")
		}

		configDir = filepath.Join(xdgConfig, OrgName, projectName)
		dataDir = filepath.Join(xdgData, OrgName, projectName)
		// Per PART 4: logs go to ~/.local/log/ not ~/.local/share/…/logs/
		logsDir = filepath.Join(homeDir, ".local", "log", OrgName, projectName)
		cacheDir = filepath.Join(xdgCache, OrgName, projectName)
		pidFile = filepath.Join(xdgData, OrgName, projectName, projectName+".pid")
		sslDir = filepath.Join(xdgConfig, OrgName, projectName, "ssl")
		// Per PART 4: security DBs reside in data dir, not config dir
		securityDir = filepath.Join(xdgData, OrgName, projectName, "security")
		dbDir = filepath.Join(xdgData, OrgName, projectName, "db")
		// Per PART 4: user backups go to ~/.local/share/Backups/{org}/{project}/
		userBackup = filepath.Join(xdgData, "Backups", OrgName, projectName)
	}
	// AI.md PART 8: prefer the system backup dir when writable; in user mode
	// the fallback is the user backup dir.
	backupDir = preferSystemBackupDir(goos, projectName, userBackup)
	return
}

// GetDefaultDirs returns OS-specific default directories based on privileges (legacy)
// Uses {org}/{name} structure: /etc/apimgr/ipgaze/, ~/.config/apimgr/ipgaze/
func GetDefaultDirs(projectName string) (configDir, dataDir, logsDir string) {
	config, data, logs, _, _, _, _, _, _ := GetFullDirs(projectName)
	return config, data, logs
}

// GetDefaultDirsLegacy returns OS-specific default directories based on privileges
// Deprecated: Use GetFullDirs instead
func GetDefaultDirsLegacy(projectName string) (configDir, dataDir, logsDir string) {
	// Elevation is locked at process start, never re-derived from the live EUID.
	if isElevated() {
		configDir, dataDir, logsDir = rootDirsLegacy(runtime.GOOS, projectName)
	} else {
		var homeDir string
		currentUser, err := user.Current()
		if err == nil {
			homeDir = currentUser.HomeDir
		} else {
			homeDir = os.Getenv("HOME")
			if homeDir == "" {
				homeDir = os.Getenv("USERPROFILE")
			}
		}
		configDir, dataDir, logsDir = userDirsLegacy(runtime.GOOS, projectName, homeDir)
	}

	return configDir, dataDir, logsDir
}

// rootDirsLegacy returns legacy OS-specific directories for a privileged process.
func rootDirsLegacy(goos, projectName string) (configDir, dataDir, logsDir string) {
	switch goos {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = "C:\\ProgramData"
		}
		configDir = filepath.Join(programData, OrgName, projectName)
		dataDir = filepath.Join(programData, OrgName, projectName, "data")
		logsDir = filepath.Join(programData, OrgName, projectName, "logs")
	// Linux, BSD, macOS
	default:
		configDir = filepath.Join("/etc", OrgName, projectName)
		dataDir = filepath.Join("/var/lib", OrgName, projectName)
		logsDir = filepath.Join("/var/log", OrgName, projectName)
	}
	return
}

// userDirsLegacy returns legacy OS-specific directories for an unprivileged user process.
func userDirsLegacy(goos, projectName, homeDir string) (configDir, dataDir, logsDir string) {
	switch goos {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(homeDir, "AppData", "Roaming")
		}
		localAppData := os.Getenv("LOCALAPPDATA")
		if localAppData == "" {
			localAppData = filepath.Join(homeDir, "AppData", "Local")
		}
		configDir = filepath.Join(appData, OrgName, projectName)
		dataDir = filepath.Join(localAppData, OrgName, projectName)
		logsDir = filepath.Join(localAppData, OrgName, projectName, "logs")
	case "darwin":
		configDir = filepath.Join(homeDir, ".config", OrgName, projectName)
		dataDir = filepath.Join(homeDir, ".local", "share", OrgName, projectName)
		logsDir = filepath.Join(homeDir, ".local", "share", OrgName, projectName, "logs")
	// Linux, BSD
	default:
		xdgConfig := os.Getenv("XDG_CONFIG_HOME")
		if xdgConfig == "" {
			xdgConfig = filepath.Join(homeDir, ".config")
		}
		xdgData := os.Getenv("XDG_DATA_HOME")
		if xdgData == "" {
			xdgData = filepath.Join(homeDir, ".local", "share")
		}

		configDir = filepath.Join(xdgConfig, OrgName, projectName)
		dataDir = filepath.Join(xdgData, OrgName, projectName)
		logsDir = filepath.Join(xdgData, OrgName, projectName, "logs")
	}
	return
}

// EnsureDirectories creates all required directories with mode-appropriate
// permissions, failing fast if any of them is not writable.
func EnsureDirectories(dirs Directories) error {
	isRoot := isElevated()
	// Container volume roots are shared by applications. Ensure they remain
	// traversable when the service drops privileges; only touch the standard
	// roots when the resolved project paths are beneath them.
	if isRoot && !testForceNonContainer && IsRunningInContainer() {
		for _, pair := range []struct{ path, root string }{{dirs.Config, "/config"}, {dirs.Data, "/data"}} {
			if pair.path == pair.root || strings.HasPrefix(pair.path, pair.root+string(os.PathSeparator)) {
				if err := ensureSharedRoot(pair.root); err != nil {
					return err
				}
			}
		}
	}
	dirsToCreate := []string{
		dirs.Config,
		dirs.Data,
		dirs.Logs,
		dirs.Cache,
		dirs.SSL,
		dirs.Security,
		dirs.DB,
		dirs.Backup,
	}
	if dirs.PID != "" {
		dirsToCreate = append(dirsToCreate, filepath.Dir(dirs.PID))
	}
	backupIsRequiredElsewhere := false
	for _, other := range []string{dirs.Config, dirs.Data, dirs.Logs, dirs.Cache, dirs.SSL, dirs.Security, dirs.DB} {
		if other != "" && filepath.Clean(other) == filepath.Clean(dirs.Backup) {
			backupIsRequiredElsewhere = true
			break
		}
	}
	for _, dir := range dirsToCreate {
		if dir != "" {
			perm := dirPermFor(isRoot)
			if filepath.Clean(dir) == filepath.Clean(dirs.SSL) || filepath.Clean(dir) == filepath.Clean(dirs.Security) {
				perm = 0o700
			}
			verifyWritable := true
			backupOnly := filepath.Clean(dir) == filepath.Clean(dirs.Backup) && !backupIsRequiredElsewhere
			if backupOnly {
				verifyWritable = false
			}
			if err := ensureDirWithMode(dir, perm, verifyWritable); err != nil {
				if backupOnly {
					continue
				}
				return err
			}
		}
	}
	return nil
}

func ensureSharedRoot(path string) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return fmt.Errorf("failed to create shared directory %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		return fmt.Errorf("failed to set shared directory permissions %s: %w", path, err)
	}
	return nil
}

// EnsureDir creates a directory with the permissions mandated by AI.md PART 8
// — 0755 when isRoot, 0700 otherwise — then verifies the directory is actually
// writable by creating, writing, and removing a probe file. Creation of a new
// directory is logged at INFO level.
func EnsureDir(path string, isRoot bool) error {
	return ensureDirWithMode(path, dirPermFor(isRoot), true)
}

func ensureDirWithMode(path string, perm os.FileMode, verifyWritable bool) error {
	info, statErr := os.Stat(path)
	missing := os.IsNotExist(statErr)
	if statErr != nil && !missing {
		return fmt.Errorf("failed to inspect directory %s: %w", path, statErr)
	}

	if err := os.MkdirAll(path, perm); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", path, err)
	}

	if missing {
		log.Printf("INFO: created directory %s (mode %#o)", path, perm)
	} else if info.Mode().Perm() != perm || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		oldMode := info.Mode().Perm()
		if info.Mode()&os.ModeSetuid != 0 {
			oldMode |= 0o4000
		}
		if info.Mode()&os.ModeSetgid != 0 {
			oldMode |= 0o2000
		}
		if info.Mode()&os.ModeSticky != 0 {
			oldMode |= 0o1000
		}
		if err := os.Chmod(path, perm); err != nil {
			return fmt.Errorf("failed to set directory permissions %s: %w", path, err)
		}
		log.Printf("INFO: repaired directory permissions %s (mode %#o -> %#o)", path, oldMode, perm)
	}

	if verifyWritable {
		probe, err := os.CreateTemp(path, ".write-test-*")
		if err != nil {
			return fmt.Errorf("directory %s is not writable: %w", path, err)
		}
		probePath := probe.Name()
		if err := probe.Close(); err != nil {
			_ = os.Remove(probePath)
			return fmt.Errorf("directory %s write probe close failed: %w", path, err)
		}
		if err := os.Remove(probePath); err != nil {
			return fmt.Errorf("directory %s write probe cleanup failed: %w", path, err)
		}
	}

	return nil
}

// EnsurePIDFile creates the PID file's parent directory and validates that it
// is writable, per AI.md PART 8.
func EnsurePIDFile(path string, isRoot bool) error {
	return EnsureDir(filepath.Dir(path), isRoot)
}

// EnsureDirs creates all required directories using the locked-at-startup mode.
func EnsureDirs(configDir, dataDir, logsDir string) error {
	isRoot := isElevated()
	if err := EnsureDir(configDir, isRoot); err != nil {
		return err
	}
	if err := EnsureDir(dataDir, isRoot); err != nil {
		return err
	}
	if err := EnsureDir(logsDir, isRoot); err != nil {
		return err
	}
	return nil
}

// testSkipDockerEnvCheck bypasses the /.dockerenv file check in IsRunningInContainer.
// It is only intended for use in unit tests.
var testSkipDockerEnvCheck bool

// testProcCommPath and testProcCgroupPath allow tests to override /proc file paths.
var testProcCommPath = "/proc/1/comm"
var testProcCgroupPath = "/proc/1/cgroup"
var testSystemdRuntimePath = "/run/systemd/system"
var testOpenRCRuntimePath = "/run/openrc"

func isSystemContainerWithInit() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	containerType := strings.ToLower(os.Getenv("container"))
	if containerType != "incus" && containerType != "lxc" && containerType != "systemd-nspawn" {
		return false
	}
	for _, path := range []string{testSystemdRuntimePath, testOpenRCRuntimePath} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}

// IsRunningInContainer checks if running inside a container.
// Detects Docker, Podman, LXC/LXD/Incus, Kubernetes, and generic container environments.
func IsRunningInContainer() bool {
	// Service-manager signals identify a host-managed process even when a
	// container marker is also present in its environment.
	if runtime.GOOS == "linux" && (os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" || os.Getenv("SVDIR") != "" || os.Getenv("S6_LOGGING") != "") {
		return false
	}

	// Incus/LXC system containers with an active init behave like hosts for
	// service management and host directory defaults.
	if isSystemContainerWithInit() {
		return false
	}

	// File-based detection: Docker, Podman, LXC/LXD/Incus
	containerFiles := []string{
		"/.dockerenv",
		"/run/.containerenv",
		"/dev/lxc",
	}
	for _, f := range containerFiles {
		if testSkipDockerEnvCheck && f == "/.dockerenv" {
			continue
		}
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}

	// Environment variable detection
	if os.Getenv("container") != "" {
		return true
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}

	// Parent process name — container init systems
	parentName := getParentProcessName()
	switch parentName {
	case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", "ipgaze":
		return true
	}

	// cgroup-based detection
	if data, err := os.ReadFile(testProcCgroupPath); err == nil {
		content := string(data)
		if strings.Contains(content, "docker") ||
			strings.Contains(content, "kubepods") ||
			strings.Contains(content, "lxc") {
			return true
		}
	}

	return false
}

// getParentProcessName returns the name of the parent process.
// Uses /proc/{ppid}/comm on Linux; falls back to ps on macOS/BSD.
// In tests, testProcCommPath overrides the /proc path so container
// detection logic can be exercised without a real container environment.
func getParentProcessName() string {
	ppid := os.Getppid()

	// Allow tests to override the /proc comm path.
	commPath := testProcCommPath
	if commPath == "/proc/1/comm" {
		commPath = fmt.Sprintf("/proc/%d/comm", ppid)
	}

	// Linux: read /proc/{ppid}/comm
	if data, err := os.ReadFile(commPath); err == nil {
		return strings.TrimSpace(string(data))
	}

	// macOS/BSD: use ps command
	cmd := exec.Command("ps", "-p", strconv.Itoa(ppid), "-o", "comm=")
	if output, err := cmd.Output(); err == nil {
		return strings.TrimSpace(string(output))
	}

	return ""
}

// GetBackupDir returns the backup directory from flag, env, or default,
// per AI.md PART 8.
// System mode (startedElevated): the system backup dir when writable, else
// {data_dir}/backup — NEVER a $HOME-derived path, because a service account's
// HOME is set to {data_dir} and a $HOME fallback would nest user-style dirs
// inside /var/lib/{internal_org}/{internal_name}/.
// User mode: the system backup dir when writable, else the user backup dir.
func GetBackupDir(flagValue string, dataDir string) string {
	if flagValue != "" {
		return flagValue
	}
	if envValue := os.Getenv("BACKUP_DIR"); envValue != "" {
		return envValue
	}
	return GetDefaultBackupDir(dataDir)
}

// GetDefaultBackupDir returns the platform backup path without applying
// BACKUP_DIR, using dataDir for the system-mode fallback when needed.
func GetDefaultBackupDir(dataDir string) string {
	if !isElevated() || (!testForceNonContainer && IsRunningInContainer()) {
		_, _, _, _, _, _, _, _, backupDir := getFullDirs(internalName, false)
		return backupDir
	}
	if dataDir == "" {
		_, dataDir, _, _, _, _, _, _, _ = getFullDirs(internalName, false)
	}
	return preferSystemBackupDir(runtime.GOOS, internalName, filepath.Join(dataDir, "backup"))
}
