package run

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/paths"
)

type backupLocationState struct {
	Primary         string   `json:"primary,omitempty"`
	UsedDirectories []string `json:"used_directories"`
}

type backupLocations struct {
	Primary        string
	Fallback       string
	StatePath      string
	PersistPrimary bool
	state          backupLocationState
}

func loadBackupLocations(primary, dataDir, statePath string, persistPrimary bool) (*backupLocations, error) {
	fallback := filepath.Join(dataDir, "backup")
	state, err := readBackupLocationState(statePath)
	if err != nil {
		return nil, err
	}
	primary = filepath.Clean(primary)
	if persistPrimary && state.Primary != "" {
		primary = state.Primary
	}
	primary, err = paths.SafeDirPath(primary)
	if err != nil {
		return nil, fmt.Errorf("validate backup primary path: %w", err)
	}
	fallback, err = paths.SafeDirPath(fallback)
	if err != nil {
		return nil, fmt.Errorf("validate backup fallback path: %w", err)
	}
	if !filepath.IsAbs(primary) || filepath.Clean(primary) != primary {
		return nil, fmt.Errorf("backup primary path is invalid")
	}
	return &backupLocations{
		Primary:        primary,
		Fallback:       filepath.Clean(fallback),
		StatePath:      statePath,
		PersistPrimary: persistPrimary,
		state:          state,
	}, nil
}

func readBackupLocationState(path string) (backupLocationState, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		previous := path + ".previous"
		previousInfo, previousErr := os.Lstat(previous)
		if os.IsNotExist(previousErr) {
			return backupLocationState{}, nil
		}
		if previousErr != nil {
			return backupLocationState{}, fmt.Errorf("inspect previous backup.state: %w", previousErr)
		}
		if !previousInfo.Mode().IsRegular() || previousInfo.Mode().Perm()&0o077 != 0 {
			return backupLocationState{}, errors.New("previous backup.state must be a private regular file")
		}
		if err := os.Rename(previous, path); err != nil {
			return backupLocationState{}, fmt.Errorf("recover previous backup.state: %w", err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return backupLocationState{}, fmt.Errorf("inspect backup.state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return backupLocationState{}, errors.New("backup.state must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return backupLocationState{}, fmt.Errorf("read backup.state: %w", err)
	}
	var state backupLocationState
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return backupLocationState{}, fmt.Errorf("parse backup.state: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return backupLocationState{}, errors.New("backup.state has trailing data")
	}
	if state.Primary != "" && (!filepath.IsAbs(state.Primary) || filepath.Clean(state.Primary) != state.Primary) {
		return backupLocationState{}, errors.New("backup.state primary path is invalid")
	}
	for _, dir := range state.UsedDirectories {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
			return backupLocationState{}, errors.New("backup.state used directory is invalid")
		}
	}
	if err := os.Remove(path + ".previous"); err != nil && !os.IsNotExist(err) {
		return backupLocationState{}, fmt.Errorf("remove stale previous backup.state: %w", err)
	}
	return state, nil
}

func (l *backupLocations) directoryUsed(path string) bool {
	path = filepath.Clean(path)
	for _, used := range l.state.UsedDirectories {
		if filepath.Clean(used) == path {
			return true
		}
	}
	return false
}

func (l *backupLocations) directoryAvailable(path, serviceUser string) error {
	if err := os.MkdirAll(path, backupDirectoryMode(paths.StartedElevated())); err != nil {
		return backupDirectoryDiagnostic(path, serviceUser, nil, err)
	}
	if l.directoryUsed(path) {
		marker := filepath.Join(path, ".ipgaze-backup")
		info, err := os.Lstat(marker)
		if err != nil {
			return backupDirectoryDiagnostic(path, serviceUser, nil, fmt.Errorf("backup marker is missing: %w", err))
		}
		if !info.Mode().IsRegular() {
			return backupDirectoryDiagnostic(path, serviceUser, nil, errors.New("backup marker is not a regular file"))
		}
	}
	result := make(chan error, 1)
	go func() { result <- checkBackupDirectoryWritable(path, serviceUser) }()
	select {
	case err := <-result:
		return err
	case <-time.After(30 * time.Second):
		return backupDirectoryDiagnostic(path, serviceUser, nil, errors.New("backup directory write probe timed out after 30 seconds"))
	}
}

func (l *backupLocations) target(serviceUser string) (string, error, error) {
	primaryErr := l.directoryAvailable(l.Primary, serviceUser)
	if primaryErr == nil {
		return l.Primary, nil, nil
	}
	if l.Fallback == l.Primary {
		return "", primaryErr, primaryErr
	}
	if fallbackErr := l.directoryAvailable(l.Fallback, serviceUser); fallbackErr != nil {
		return "", primaryErr, errors.Join(primaryErr, fallbackErr)
	}
	return l.Fallback, primaryErr, nil
}

func (l *backupLocations) recordSuccess(target string) error {
	if err := ensureBackupLocationMarker(target); err != nil {
		return err
	}
	target = filepath.Clean(target)
	if !l.directoryUsed(target) {
		l.state.UsedDirectories = append(l.state.UsedDirectories, target)
		sort.Strings(l.state.UsedDirectories)
	}
	if l.PersistPrimary {
		l.state.Primary = l.Primary
	}
	return writeBackupLocationState(l.StatePath, l.state)
}

func ensureBackupLocationMarker(dir string) error {
	path := filepath.Join(dir, ".ipgaze-backup")
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("backup marker %s is not a regular file", path)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("inspect backup marker %s: %w", path, err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create backup marker %s: %w", path, err)
	}
	return file.Close()
}

func writeBackupLocationState(path string, state backupLocationState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create backup.state directory: %w", err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode backup.state: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".backup-state-*")
	if err != nil {
		return fmt.Errorf("stage backup.state: %w", err)
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if _, err := file.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write backup.state: %w", err), file.Close())
	}
	if err := file.Chmod(0o600); err != nil {
		return errors.Join(fmt.Errorf("secure backup.state: %w", err), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync backup.state: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close backup.state: %w", err)
	}
	previous := path + ".previous"
	if _, err := os.Lstat(path); err == nil {
		if _, oldErr := os.Lstat(previous); oldErr == nil {
			return errors.New("backup.state replacement recovery file already exists")
		} else if !os.IsNotExist(oldErr) {
			return fmt.Errorf("inspect previous backup.state: %w", oldErr)
		}
		if err := os.Rename(path, previous); err != nil {
			return fmt.Errorf("move existing backup.state aside: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect backup.state before replace: %w", err)
	}
	if err := os.Rename(temporary, path); err != nil {
		if _, oldErr := os.Lstat(previous); oldErr == nil {
			if restoreErr := os.Rename(previous, path); restoreErr != nil {
				return errors.Join(fmt.Errorf("install backup.state: %w", err), fmt.Errorf("restore backup.state: %w", restoreErr))
			}
		}
		return fmt.Errorf("install backup.state: %w", err)
	}
	if err := os.Remove(previous); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove previous backup.state: %w", err)
	}
	return nil
}

func (l *backupLocations) syncFallback(serviceUser string) error {
	if l.Fallback == l.Primary {
		return nil
	}
	files, err := listAllBackupFiles(l.Fallback)
	if err != nil || len(files) == 0 {
		return err
	}
	sort.SliceStable(files, func(i, j int) bool {
		iIncremental := backupIncrementalFileRe.MatchString(files[i].name)
		jIncremental := backupIncrementalFileRe.MatchString(files[j].name)
		if iIncremental != jIncremental {
			return !iIncremental
		}
		return files[i].name < files[j].name
	})
	if err := l.directoryAvailable(l.Primary, serviceUser); err != nil {
		return err
	}
	for _, source := range files {
		info, err := os.Lstat(source.path)
		if err != nil {
			return fmt.Errorf("inspect fallback backup %s: %w", source.name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("fallback backup %s is not a regular file", source.name)
		}
		destination := filepath.Join(l.Primary, source.name)
		destinationInfo, destinationErr := os.Lstat(destination)
		if destinationErr == nil {
			if !destinationInfo.Mode().IsRegular() {
				return fmt.Errorf("primary backup %s is not a regular file", source.name)
			}
			if !source.mod.After(destinationInfo.ModTime()) {
				sourceHash, sourceHashErr := backupFileSHA256(source.path)
				destinationHash, destinationHashErr := backupFileSHA256(destination)
				if destinationInfo.ModTime().After(source.mod) || sourceHashErr == nil && destinationHashErr == nil && sourceHash == destinationHash {
					if err := os.Remove(source.path); err != nil {
						return fmt.Errorf("remove synced fallback backup %s: %w", source.name, err)
					}
				}
				continue
			}
		} else if !os.IsNotExist(destinationErr) {
			return fmt.Errorf("inspect primary backup %s: %w", source.name, destinationErr)
		}
		if err := syncBackupFile(source.path, destination); err != nil {
			return fmt.Errorf("sync fallback backup %s: %w", source.name, err)
		}
		if err := os.Remove(source.path); err != nil {
			return fmt.Errorf("remove synced fallback backup %s: %w", source.name, err)
		}
	}
	return l.recordSuccess(l.Primary)
}

func syncBackupFile(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	candidate, err := os.CreateTemp(filepath.Dir(destination), ".ipgaze-backup-sync-*")
	if err != nil {
		return err
	}
	candidatePath := candidate.Name()
	defer func() { _ = os.Remove(candidatePath) }()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(candidate, hash), input); err != nil {
		return errors.Join(err, candidate.Close())
	}
	if err := candidate.Chmod(0o600); err != nil {
		return errors.Join(err, candidate.Close())
	}
	if err := candidate.Sync(); err != nil {
		return errors.Join(err, candidate.Close())
	}
	if err := candidate.Close(); err != nil {
		return err
	}
	copiedHash := hex.EncodeToString(hash.Sum(nil))
	sourceHash, err := backupFileSHA256(source)
	if err != nil {
		return err
	}
	if copiedHash != sourceHash {
		return errors.New("copied backup SHA-256 does not match source")
	}
	return replaceVerifiedBackup(candidatePath, destination)
}

func backupFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func newestFullBackupInDirs(primary, fallback string) (string, error) {
	files, err := allBackupFilesInDirs(primary, fallback)
	if err != nil {
		return "", err
	}
	var candidates []backupFileInfo
	for _, file := range files {
		if !backupFullFileRe.MatchString(file.name) {
			continue
		}
		file.backupDate = backupFilenameDate(file.name)
		candidates = append(candidates, file)
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no full backup archive found in %s or %s", primary, fallback)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].backupDate.Equal(candidates[j].backupDate) {
			return candidates[i].backupDate.After(candidates[j].backupDate)
		}
		return candidates[i].mod.After(candidates[j].mod)
	})
	return candidates[0].path, nil
}

func backupTestArchivePathsInDirs(primary, fallback, namedArchive string) ([]string, error) {
	if namedArchive != "" {
		path, err := resolveBackupArchiveInDirs(namedArchive, primary, fallback)
		if err != nil {
			return nil, err
		}
		return []string{path}, nil
	}
	full, err := newestFullBackupInDirs(primary, fallback)
	if err != nil {
		return nil, err
	}
	archives := []string{full}
	for _, slot := range []string{"daily", "hourly"} {
		var selected string
		var selectedMod time.Time
		var failures []error
		for _, dir := range []string{primary, fallback} {
			for _, suffix := range []string{".tar.gz", ".tar.gz.enc"} {
				path := filepath.Join(dir, "ipgaze-"+slot+suffix)
				info, err := os.Lstat(path)
				if os.IsNotExist(err) {
					continue
				}
				if err != nil {
					failures = append(failures, fmt.Errorf("inspect backup archive %s: %w", path, err))
					continue
				}
				if selected == "" || info.ModTime().After(selectedMod) {
					selected = path
					selectedMod = info.ModTime()
				}
			}
		}
		if selected == "" && len(failures) > 0 {
			return nil, errors.Join(failures...)
		}
		if selected != "" {
			archives = append(archives, selected)
		}
	}
	return archives, nil
}

func resolveBackupArchiveInDirs(name, primary, fallback string) (string, error) {
	if name == "" {
		return "", errors.New("backup archive name is empty")
	}
	if info, err := os.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("backup archive %s is not a regular file", name)
		}
		return name, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect backup archive %s: %w", name, err)
	}
	if filepath.IsAbs(name) || filepath.Base(name) != name {
		return "", fmt.Errorf("backup archive %s does not exist", name)
	}
	var failures []error
	for _, dir := range []string{primary, fallback} {
		candidate := filepath.Join(dir, name)
		info, err := os.Lstat(candidate)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("inspect backup archive %s: %w", candidate, err))
			continue
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("backup archive %s is not a regular file", candidate)
		}
		return candidate, nil
	}
	if len(failures) > 0 {
		return "", errors.Join(failures...)
	}
	return "", fmt.Errorf("backup archive %s does not exist in either backup directory", name)
}

func allBackupFilesInDirs(primary, fallback string) ([]backupFileInfo, error) {
	byName := make(map[string]backupFileInfo)
	var failures []error
	for _, dir := range []string{primary, fallback} {
		if dir == "" {
			continue
		}
		files, err := listAllBackupFiles(dir)
		if err != nil {
			failures = append(failures, fmt.Errorf("list backup directory %s: %w", dir, err))
			continue
		}
		for _, file := range files {
			current, found := byName[file.name]
			if !found || file.mod.After(current.mod) {
				byName[file.name] = file
			}
		}
	}
	if len(byName) == 0 && len(failures) > 0 {
		return nil, errors.Join(failures...)
	}
	files := make([]backupFileInfo, 0, len(byName))
	for _, file := range byName {
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	return files, nil
}
