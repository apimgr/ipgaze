package run

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/cache"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/paths"
)

const serverSpecVersionStateKey = "server.spec_version"

type startupResetResult struct {
	firstRun       bool
	writeNodeState bool
	writeDBState   bool
}

func prepareStartupReset(ctx context.Context, dirs paths.Directories, configPath string, instanceLock *instanceFileLock) (startupResetResult, error) {
	cfg, err := config.LoadConfigForReset(configPath)
	if err != nil {
		return startupResetResult{}, err
	}
	cutoff, requiredVersion, err := requiredResetVersion(time.Now().UTC())
	if err != nil {
		return startupResetResult{}, err
	}
	nodeVersion := strings.TrimSpace(cfg.Server.SpecVersion)
	var store *db.Store
	databaseHasState := false
	databaseHasApplication := false
	databaseVersion := ""
	driver := cfg.Database.NormalizedDriver()
	if driver == "sqlite" {
		databasePath, pathErr := db.ResolveSQLiteDatabaseFile(&cfg.Database, dirs.DB)
		if pathErr != nil {
			return startupResetResult{}, pathErr
		}
		info, statErr := os.Stat(databasePath)
		if statErr == nil {
			if !info.Mode().IsRegular() {
				log.Printf("WARN: app reset found a non-regular SQLite database path; no data was deleted")
				return startupResetResult{}, nil
			}
			store, err = db.OpenForReset(&cfg.Database, dirs.DB)
		} else if !os.IsNotExist(statErr) {
			log.Printf("WARN: app reset could not inspect the SQLite database; no data was deleted: %v", statErr)
			return startupResetResult{}, nil
		}
	} else {
		store, err = db.OpenForReset(&cfg.Database, dirs.DB)
	}
	if err != nil {
		log.Printf("WARN: app reset could not reach the configured database; no data was deleted: %v", err)
		return startupResetResult{}, nil
	}
	if store != nil {
		resetStore := store
		defer func() {
			if closeErr := resetStore.Close(); closeErr != nil {
				log.Printf("WARN: close database after app reset check: %v", closeErr)
			}
		}()
		databaseHasState, err = db.HasApplicationStateTable(ctx, store)
		if err != nil {
			log.Printf("WARN: app reset could not inspect application database state; no data was deleted: %v", err)
			return startupResetResult{}, nil
		}
		databaseHasApplication, err = db.HasApplicationTables(ctx, store)
		if err != nil {
			log.Printf("WARN: app reset could not inspect application tables; no data was deleted: %v", err)
			return startupResetResult{}, nil
		}
		if databaseHasState {
			err = store.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, serverSpecVersionStateKey).Scan(&databaseVersion)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				log.Printf("WARN: app reset could not read database specification state; no data was deleted: %v", err)
				return startupResetResult{}, nil
			}
		}
	}
	databaseStale := databaseHasApplication && !versionAtOrAfter(databaseVersion, cutoff)
	nodeStale := nodeVersion != "" && !versionAtOrAfter(nodeVersion, cutoff)
	if nodeVersion == "" && databaseHasApplication {
		nodeStale = true
	}
	firstRun := nodeVersion == "" && !databaseHasApplication
	if firstRun {
		return startupResetResult{firstRun: true, writeNodeState: true, writeDBState: true}, nil
	}
	if !AppResetEnabled && AppResetFloor == "" {
		if databaseStale || nodeStale {
			log.Printf("WARN: installed specification version is older than reset cutoff %s and app_reset is not set; no data was deleted", cutoff)
		}
		return startupResetResult{}, nil
	}
	if !databaseStale && !nodeStale {
		return startupResetResult{writeDBState: nodeVersion != "" && !databaseHasState}, nil
	}
	if instanceLock == nil {
		return startupResetResult{}, errors.New("app reset requires the startup instance lock")
	}
	if err := instanceLock.upgrade(); err != nil {
		return startupResetResult{}, err
	}

	if databaseStale {
		if cfg.Cache.Type == "redis" || cfg.Cache.Type == "valkey" {
			if cacheErr := cache.ClearApplicationKeys(ctx, cfg.Cache); cacheErr != nil {
				log.Printf("WARN: could not remove application cache keys during app reset: %v", cacheErr)
			}
		}
		if store != nil {
			if closeErr := store.Close(); closeErr != nil {
				return startupResetResult{}, fmt.Errorf("close read-only database before reset: %w", closeErr)
			}
			store = nil
		}
		writable, openErr := db.OpenWritableForReset(&cfg.Database, dirs.DB)
		if openErr != nil {
			return startupResetResult{}, fmt.Errorf("open database for app reset: %w", openErr)
		}
		dropErr := db.DropApplicationTables(ctx, writable)
		closeErr := writable.Close()
		if err := errors.Join(dropErr, closeErr); err != nil {
			return startupResetResult{}, fmt.Errorf("reset application database: %w", err)
		}
	}
	if nodeStale {
		files, prepareErr := config.PrepareResetConfigFiles(configPath, "0", true)
		if prepareErr != nil {
			return startupResetResult{}, prepareErr
		}
		if writeErr := config.WriteResetConfigFiles(configPath, files); writeErr != nil {
			return startupResetResult{}, writeErr
		}
		if wipeErr := wipeApplicationDirectories(dirs, cfg, databaseStale); wipeErr != nil {
			return startupResetResult{}, wipeErr
		}
		files, prepareErr = config.PrepareResetConfigFiles(configPath, "", false)
		if prepareErr != nil {
			return startupResetResult{}, prepareErr
		}
		if writeErr := config.WriteResetServerFile(configPath, files.Server); writeErr != nil {
			return startupResetResult{}, writeErr
		}
	}
	if err := instanceLock.downgrade(); err != nil {
		return startupResetResult{}, err
	}
	log.Printf("WARN: app reset completed; recorded node version %q, recorded database version %q, required version %s", nodeVersion, databaseVersion, requiredVersion)
	return startupResetResult{writeNodeState: nodeStale, writeDBState: databaseStale}, nil
}

func requiredResetVersion(now time.Time) (string, string, error) {
	if len(ProjectSpecVersion) != 12 || !allDigits(ProjectSpecVersion) {
		return "", "", fmt.Errorf("invalid embedded project specification version %q", ProjectSpecVersion)
	}
	if len(AppResetCutoff) != 12 || !allDigits(AppResetCutoff) {
		return "", "", fmt.Errorf("invalid embedded app reset cutoff %q", AppResetCutoff)
	}
	if len(AppResetBaseCutoff) != 12 || !allDigits(AppResetBaseCutoff) {
		return "", "", fmt.Errorf("invalid embedded app reset base cutoff %q", AppResetBaseCutoff)
	}
	cutoff := AppResetBaseCutoff
	if AppResetEnabled && AppResetCutoff > cutoff {
		cutoff = AppResetCutoff
	}
	if AppResetFloor != "" {
		if len(AppResetFloor) != 12 || !allDigits(AppResetFloor) {
			return "", "", fmt.Errorf("invalid embedded app reset floor %q", AppResetFloor)
		}
		if AppResetFloor > cutoff {
			cutoff = AppResetFloor
		}
	}
	if !AppResetEnabled && AppResetFloor == "" {
		return cutoff, ProjectSpecVersion, nil
	}
	if cutoff > now.Format("200601021504") {
		cutoff = AppResetBaseCutoff
		if AppResetFloor > cutoff {
			cutoff = AppResetFloor
		}
	}
	required := ProjectSpecVersion
	if cutoff > required {
		required = cutoff
	}
	return cutoff, required, nil
}

func allDigits(value string) bool {
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func versionAtOrAfter(version, cutoff string) bool {
	return len(version) == 12 && allDigits(version) && version >= cutoff
}

func wipeApplicationDirectories(dirs paths.Directories, cfg *config.AppConfig, databaseReset bool) error {
	defaults := paths.GetPlatformDirectories(projectName)
	ownedRoots := []string{defaults.Config, defaults.Data, defaults.Cache, defaults.Logs, defaults.DB, defaults.Backup}
	var external []string
	var preservedDatabaseFiles []string
	var databasePath string
	if cfg != nil && cfg.Database.NormalizedDriver() == "sqlite" {
		resolved, pathErr := db.ResolveSQLiteDatabaseFile(&cfg.Database, dirs.DB)
		if pathErr != nil {
			return fmt.Errorf("resolve SQLite database during reset: %w", pathErr)
		}
		databasePath = resolved
		if !databaseReset && databasePath != "" && pathWithinOwnedRoots(databasePath, ownedRoots) {
			for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
				path := databasePath + suffix
				info, statErr := os.Lstat(path)
				if statErr == nil && info.Mode().IsRegular() {
					preservedDatabaseFiles = append(preservedDatabaseFiles, path)
				} else if statErr != nil && !os.IsNotExist(statErr) {
					return fmt.Errorf("inspect SQLite database reset file %s: %w", path, statErr)
				}
			}
		}
	}
	for _, item := range []struct {
		path  string
		label string
		keep  map[string]bool
	}{
		{dirs.Data, "data", map[string]bool{"tor": true, "i2p": true}},
		{dirs.Cache, "cache", nil},
		{dirs.Logs, "log", map[string]bool{"audit.log": true, "audit.anchor": true, "audit": true}},
		{dirs.DB, "database", nil},
		{dirs.Backup, "backup", nil},
	} {
		if !pathWithinOwnedRoots(item.path, ownedRoots) {
			external = append(external, item.label+"="+item.path)
			continue
		}
		if err := removeResetDirectoryContentsPreserving(item.path, item.keep, preservedDatabaseFiles); err != nil {
			return fmt.Errorf("wipe app-owned %s directory %s: %w", item.label, item.path, err)
		}
	}
	if databaseReset && databasePath != "" {
		if pathWithinOwnedRoots(databasePath, ownedRoots) {
			for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
				if err := os.Remove(databasePath + suffix); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("remove SQLite database reset file %s: %w", databasePath+suffix, err)
				}
			}
		} else {
			external = append(external, "database_file="+databasePath)
		}
	}
	if err := removeResetDirectoryContents(dirs.Config, map[string]bool{"server.yml": true, "secrets.yml": true, "instance.lock": true, "ssl": true, "tor": true, "i2p": true}); err != nil {
		return fmt.Errorf("wipe app-owned config directory %s: %w", dirs.Config, err)
	}
	if len(external) > 0 {
		log.Printf("WARN: app reset left externally configured paths untouched: %s", strings.Join(external, ", "))
	}
	return nil
}

func pathWithinOwnedRoots(candidate string, roots []string) bool {
	if candidate == "" {
		return false
	}
	absolute, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	for _, root := range roots {
		rootAbsolute, rootErr := filepath.Abs(root)
		if rootErr != nil {
			continue
		}
		relative, relErr := filepath.Rel(filepath.Clean(rootAbsolute), filepath.Clean(absolute))
		if relErr == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func removeResetDirectoryContents(root string, keep map[string]bool) error {
	return removeResetDirectoryContentsPreserving(root, keep, nil)
}

func removeResetDirectoryContentsPreserving(root string, keep map[string]bool, preservedPaths []string) error {
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	absolutePreserved := make([]string, 0, len(preservedPaths))
	for _, preserved := range preservedPaths {
		absolute, absErr := filepath.Abs(preserved)
		if absErr != nil {
			return absErr
		}
		absolutePreserved = append(absolutePreserved, filepath.Clean(absolute))
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		absolutePath, absErr := filepath.Abs(path)
		if absErr != nil {
			return absErr
		}
		absolutePath = filepath.Clean(absolutePath)
		preserveHere := false
		preserveExact := false
		for _, preserved := range absolutePreserved {
			if preserved == absolutePath {
				info, statErr := os.Lstat(path)
				if statErr == nil && info.Mode().IsRegular() {
					preserveExact = true
				}
				continue
			}
			relative, relErr := filepath.Rel(absolutePath, preserved)
			if relErr == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				preserveHere = true
				break
			}
		}
		if preserveExact {
			continue
		}
		if preserveHere {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				return statErr
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				if err := os.RemoveAll(path); err != nil {
					return err
				}
				continue
			}
			if err := removeResetDirectoryContentsPreserving(path, nil, absolutePreserved); err != nil {
				return err
			}
			continue
		}
		if keep[entry.Name()] {
			info, statErr := os.Lstat(path)
			if statErr == nil && info.Mode()&os.ModeSymlink == 0 {
				continue
			}
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}

func persistSpecVersion(ctx context.Context, store *db.Store, configDir string, cfg *config.AppConfig, result startupResetResult) error {
	_, required, err := requiredResetVersion(time.Now().UTC())
	if err != nil {
		return err
	}
	if result.writeNodeState {
		if err := config.SetConfigValue(configDir, "server.spec_version", required); err != nil {
			return fmt.Errorf("write server.spec_version: %w", err)
		}
		cfg.Server.SpecVersion = required
	}
	if result.writeDBState {
		if store == nil {
			return errors.New("database is unavailable for server.spec_version")
		}
		if _, err := store.ExecContext(ctx, `UPDATE server_state SET value = ? WHERE key = ?`, required, serverSpecVersionStateKey); err != nil {
			return fmt.Errorf("update database server.spec_version: %w", err)
		}
		var existing string
		if err := store.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, serverSpecVersionStateKey).Scan(&existing); errors.Is(err, sql.ErrNoRows) {
			if _, insertErr := store.ExecContext(ctx, `INSERT INTO server_state (key, value) VALUES (?, ?)`, serverSpecVersionStateKey, required); insertErr != nil {
				return fmt.Errorf("insert database server.spec_version: %w", insertErr)
			}
		} else if err != nil {
			return fmt.Errorf("verify database server.spec_version: %w", err)
		}
	}
	return nil
}
