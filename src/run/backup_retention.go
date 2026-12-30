package run

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	commonformat "github.com/apimgr/ipgaze/src/common/format"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/email"
	applog "github.com/apimgr/ipgaze/src/log"
)

var backupIncrementalFileRe = regexp.MustCompile(`^ipgaze-(daily|hourly)\.tar\.gz(\.enc)?$`)
var backupFullFileRe = regexp.MustCompile(`^ipgaze_backup_(\d{4}-\d{2}-\d{2})(?:_\d{6}(?:-\d+)?)?\.tar\.gz(\.enc)?$`)

type backupFileInfo struct {
	path       string
	name       string
	mod        time.Time
	backupDate time.Time
	size       int64
	unclassified bool
}

// listFullBackups returns the timestamped full backups in backupDir, newest first.
func listFullBackups(backupDir string) ([]backupFileInfo, error) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []backupFileInfo
	for _, e := range entries {
		if e.IsDir() || !backupFullFileRe.MatchString(e.Name()) {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		backupDate := backupFilenameDate(e.Name())
		out = append(out, backupFileInfo{
			path:       filepath.Join(backupDir, e.Name()),
			name:       e.Name(),
			mod:        info.ModTime(),
			backupDate: backupDate,
			size:       info.Size(),
			unclassified: backupDate.IsZero(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].backupDate.Equal(out[j].backupDate) {
			return out[i].backupDate.After(out[j].backupDate)
		}
		return out[i].mod.After(out[j].mod)
	})
	return out, nil
}

func backupFilenameDate(name string) time.Time {
	match := backupFullFileRe.FindStringSubmatch(name)
	if len(match) != 3 {
		return time.Time{}
	}
	date, err := time.ParseInLocation("2006-01-02", match[1], time.UTC)
	if err != nil {
		return time.Time{}
	}
	return date
}

func listRetentionFullBackups(backupDir string) ([]backupFileInfo, error) {
	fulls, err := listFullBackups(backupDir)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(fulls))
	for _, full := range fulls {
		known[full.name] = true
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return fulls, nil
		}
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if known[name] || entry.IsDir() || !strings.HasPrefix(name, "ipgaze_backup_") || !strings.Contains(name, ".tar.gz") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		fulls = append(fulls, backupFileInfo{path: filepath.Join(backupDir, name), name: name, mod: info.ModTime(), size: info.Size(), unclassified: true})
	}
	sort.Slice(fulls, func(i, j int) bool {
		left := fulls[i].backupDate
		if left.IsZero() {
			left = fulls[i].mod.UTC()
		}
		right := fulls[j].backupDate
		if right.IsZero() {
			right = fulls[j].mod.UTC()
		}
		if !left.Equal(right) {
			return left.After(right)
		}
		return fulls[i].mod.After(fulls[j].mod)
	})
	return fulls, nil
}

func removeUnverifiedBackupArtifacts(backupDir string) error {
	entries, err := os.ReadDir(backupDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".ipgaze-backup-") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return fmt.Errorf("inspect backup artifact %s: %w", entry.Name(), infoErr)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(backupDir, entry.Name())); err != nil {
			return fmt.Errorf("remove unverified backup artifact %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func newestFullBackup(backupDir string) (string, error) {
	fulls, err := listFullBackups(backupDir)
	if err != nil {
		return "", err
	}
	if len(fulls) == 0 {
		return "", fmt.Errorf("no full backup archive found in %s", backupDir)
	}
	return fulls[0].path, nil
}

func backupTestArchivePaths(backupDir, namedArchive string) ([]string, error) {
	if namedArchive != "" {
		return []string{namedArchive}, nil
	}
	full, err := newestFullBackup(backupDir)
	if err != nil {
		return nil, err
	}
	archives := []string{full}
	for _, slot := range []string{"daily", "hourly"} {
		var selected string
		var selectedMod time.Time
		for _, suffix := range []string{".tar.gz", ".tar.gz.enc"} {
			path := filepath.Join(backupDir, "ipgaze-"+slot+suffix)
			info, err := os.Lstat(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				selected = path
				break
			}
			if selected == "" || info.ModTime().After(selectedMod) {
				selected = path
				selectedMod = info.ModTime()
			}
		}
		if selected != "" {
			archives = append(archives, selected)
		}
	}
	return archives, nil
}

func listAllBackupFiles(backupDir string) ([]backupFileInfo, error) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []backupFileInfo
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasPrefix(name, "ipgaze_backup_") || !strings.Contains(name, ".tar.gz")) && !backupIncrementalFileRe.MatchString(name) {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		out = append(out, backupFileInfo{path: filepath.Join(backupDir, name), name: name, mod: info.ModTime(), size: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mod.After(out[j].mod) })
	return out, nil
}

func preserveExistingDailyFull(dailyPath string, snapshotAt time.Time) error {
	baseName := strings.TrimSuffix(filepath.Base(dailyPath), ".tar.gz")
	baseName = strings.TrimSuffix(baseName, "_"+snapshotAt.UTC().Format("2006-01-02"))
	dir := filepath.Dir(dailyPath)
	stamp := snapshotAt.UTC().Format("2006-01-02_150405")
	candidates := []string{dailyPath, dailyPath + ".enc"}
	sequence := 0
	for _, existing := range candidates {
		if _, err := os.Lstat(existing); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("stat existing full %s: %w", existing, err)
		}
		extension := ".tar.gz"
		if strings.HasSuffix(existing, ".enc") {
			extension += ".enc"
		}
		var preserved string
		for {
			suffix := ""
			if sequence > 0 {
				suffix = fmt.Sprintf("-%02d", sequence)
			}
			preserved = filepath.Join(dir, fmt.Sprintf("%s_%s%s%s", baseName, stamp, suffix, extension))
			sequence++
			if _, err := os.Lstat(preserved); os.IsNotExist(err) {
				break
			} else if err != nil {
				return fmt.Errorf("check preserved backup path %s: %w", preserved, err)
			}
		}
		if err := os.Rename(existing, preserved); err != nil {
			return fmt.Errorf("preserve existing full %s as %s: %w", existing, preserved, err)
		}
	}
	return nil
}

// isFalseyRetentionValue implements AI.md PART 21's "falsey values" table for
// disabling max_total_size: 0, false, no, none, disable, disabled, off.
func isFalseyRetentionValue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "no", "none", "disable", "disabled", "off", "":
		return true
	}
	return false
}

// parseByteSize parses sizes like "500M", "10G", "1T", or a plain byte count.
func parseByteSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "T"):
		mult = 1 << 40
		s = strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "G"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "K"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q: %w", s, err)
	}
	return int64(n * float64(mult)), nil
}

// backupDirSize returns the total size in bytes of all files under dir.
func backupDirSize(dir string) (int64, error) {
	var total int64
	err := filepath.Walk(dir, func(_ string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if !fi.IsDir() {
			total += fi.Size()
		}
		return nil
	})
	if os.IsNotExist(err) {
		return 0, nil
	}
	return total, err
}

// parseBackupSizeCap resolves retention.max_total_size ("10%", "50G", "0", …)
// to an absolute byte cap. ok=false means the cap is disabled.
func parseBackupSizeCap(spec, backupDir string) (capBytes int64, ok bool, err error) {
	if isFalseyRetentionValue(spec) {
		return 0, false, nil
	}
	trimmed := strings.TrimSpace(spec)
	if strings.HasSuffix(trimmed, "%") {
		pct, perr := strconv.ParseFloat(strings.TrimSuffix(trimmed, "%"), 64)
		if perr != nil || pct <= 0 {
			return 0, false, fmt.Errorf("invalid max_total_size percentage %q", spec)
		}
		free, _, dsErr := diskFreeAndUsedPercent(backupDir)
		if dsErr != nil {
			return 0, false, dsErr
		}
		files, listErr := listAllBackupFiles(backupDir)
		if listErr != nil {
			return 0, false, listErr
		}
		var used int64
		for _, file := range files {
			used += file.size
		}
		// Approximate volume total as free + currently used backup size; this
		// is a soft cap and does not require statfs's raw block-total field.
		volumeTotal := free + uint64(used)
		return int64(float64(volumeTotal) * pct / 100.0), true, nil
	}
	n, perr := parseByteSize(trimmed)
	if perr != nil {
		return 0, false, perr
	}
	if n <= 0 {
		return 0, false, nil
	}
	return n, true, nil
}

// keepPeriodic marks up to n of fulls (in newest-first order) as kept, where
// matches(f.mod) is true — used for weekly/monthly/yearly retention buckets.
func keepPeriodic(fulls []backupFileInfo, keep map[string]bool, n int, matches func(time.Time) bool) {
	if n <= 0 {
		return
	}
	kept := 0
	for _, f := range fulls {
		if !matches(f.mod) {
			continue
		}
		keep[f.path] = true
		kept++
		if kept >= n {
			return
		}
	}
}

func retainedBackupFulls(fulls []backupFileInfo, retention config.BackupRetentionConfig) map[string]bool {
	keep := make(map[string]bool, len(fulls))
	var daily, weekly, monthly, yearly int
	for _, full := range fulls {
		category := "daily"
		if !full.unclassified {
			date := full.backupDate
			if date.IsZero() {
				date = full.mod.UTC()
			}
			switch {
			case retention.KeepYearly > 0 && date.Month() == time.January && date.Day() == 1:
				category = "yearly"
			case retention.KeepMonthly > 0 && date.Day() == 1:
				category = "monthly"
			case retention.KeepWeekly > 0 && date.Weekday() == time.Sunday:
				category = "weekly"
			}
		}
		var count, limit *int
		switch category {
		case "yearly":
			count, limit = &yearly, &retention.KeepYearly
		case "monthly":
			count, limit = &monthly, &retention.KeepMonthly
		case "weekly":
			count, limit = &weekly, &retention.KeepWeekly
		default:
			count, limit = &daily, &retention.MaxBackups
		}
		if *count < *limit {
			keep[full.path] = true
			*count = *count + 1
		}
	}
	return keep
}

// applyBackupRetention enforces AI.md PART 21's backup retention policy
// (max_backups, keep_weekly, keep_monthly, keep_yearly, max_total_size) on
// the timestamped full backups in backupDir. Only called after a successful
// backup creation + verification (PART 21 Backup Creation Flow step 7).
func applyBackupRetention(backupDir string, retention config.BackupRetentionConfig, logMgr *applog.Manager, backupPasswords ...string) {
	password := ""
	if len(backupPasswords) > 0 {
		password = backupPasswords[0]
	}
	fulls, err := listRetentionFullBackups(backupDir)
	if err != nil {
		log.Printf("backup retention: list backups: %v", err)
		return
	}
	allFiles, err := listAllBackupFiles(backupDir)
	if err != nil {
		log.Printf("backup retention: list all backup files: %v", err)
		return
	}
	if len(fulls) == 0 && len(allFiles) == 0 {
		return
	}

	maxBackups := retention.MaxBackups
	if maxBackups < 1 {
		maxBackups = 1
	}

	retention.MaxBackups = maxBackups
	keep := retainedBackupFulls(fulls, retention)

	baseReferences, referencesOK := backupIncrementalBaseReferences(backupDir, password)
	if !referencesOK {
		log.Printf("backup retention: cannot safely read incremental base manifests; skipping pruning")
		return
	}
	for _, full := range fulls {
		if baseReferences[full.name] {
			keep[full.path] = true
		}
	}

	var deleted []string
	for _, f := range fulls {
		if keep[f.path] {
			continue
		}
		if rmErr := os.Remove(f.path); rmErr != nil {
			log.Printf("backup retention: remove %s: %v", f.path, rmErr)
			continue
		}
		deleted = append(deleted, f.name)
	}

	// Hard size cap applies to all backup archives, including the one daily
	// and one hourly incremental that are excluded from count retention.
	if cap, ok, capErr := parseBackupSizeCap(retention.MaxTotalSize, backupDir); capErr != nil {
		log.Printf("backup retention: max_total_size: %v", capErr)
	} else if ok {
		remaining, lerr := listAllBackupFiles(backupDir)
		if lerr == nil {
			var total int64
			for _, f := range remaining {
				total += f.size
			}
			for total > cap {
				refs, refsOK := backupIncrementalBaseReferences(backupDir, password)
				if !refsOK {
					log.Printf("backup retention: cannot safely read incremental base manifests during size pruning")
					break
				}
				removed := false
				for i := len(remaining) - 1; i >= 0; i-- {
					f := remaining[i]
					if keep[f.path] || refs[f.name] || backupIncrementalFileRe.MatchString(f.name) {
						continue
					}
					if rmErr := os.Remove(f.path); rmErr != nil {
						continue
					}
					total -= f.size
					deleted = append(deleted, f.name)
					remaining = append(remaining[:i], remaining[i+1:]...)
					removed = true
					break
				}
				if !removed {
					log.Printf("WARN backup.cap_exceeded_protected_restore_set: size target cannot be met while preserving rolling incrementals and their full bases")
					break
				}
			}
		}
	}

	if len(deleted) > 0 {
		log.Printf("backup retention: deleted %d old backup(s): %s", len(deleted), strings.Join(deleted, ", "))
		if logMgr != nil {
			// AI.md PART 21 requires a per-file backup.deleted event in addition
			// to the aggregate retention_cleanup summary.
			for _, name := range deleted {
				logMgr.WriteAuditEvent("", "backup.deleted", "backup", "info", "success", "", map[string]any{
					"filename": name,
					"reason":   "retention",
				})
			}
			remaining, _ := listAllBackupFiles(backupDir)
			logMgr.WriteAuditEvent("", "backup.retention_cleanup", "backup", "info", "success", "", map[string]any{
				"deleted":   deleted,
				"remaining": len(remaining),
			})
		}
	}
}

func backupIncrementalBaseReferences(backupDir, password string) (map[string]bool, bool) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]bool{}, true
		}
		return nil, false
	}
	refs := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !backupIncrementalFileRe.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(backupDir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, false
		}
		if strings.HasSuffix(path, ".enc") {
			header, headerErr := readBackupEncryptionHeader(raw)
			if headerErr != nil || header.baseName == "" || !validBackupArchivePath(header.baseName) || filepath.Base(header.baseName) != header.baseName {
				return nil, false
			}
			refs[header.baseName] = true
			continue
		}
		archive := raw
		manifest, err := readBackupManifest(archive)
		if err != nil {
			return nil, false
		}
		kind, _ := manifest["type"].(string)
		if kind == "full" {
			continue
		}
		if kind != "incremental" {
			return nil, false
		}
		base, ok := manifest["base_backup"].(string)
		if !ok || !validBackupArchivePath(base) || filepath.Base(base) != base {
			return nil, false
		}
		refs[base] = true
	}
	return refs, true
}

// backupDiskSpaceExceeded implements AI.md PART 21 Backup Creation Flow step 2:
// check free disk space before creating a backup. Returns skip=true with a
// human-readable reason (and writes a backup.skipped_disk_full audit event)
// when disk usage exceeds thresholdPercent, or when there isn't roughly
// enough free space to hold another backup the size of the most recent one.
// Platforms without a statfs-style syscall (see disk_space_other.go) always
// return skip=false — the check degrades gracefully rather than blocking backups.
func backupDiskSpaceExceeded(backupDir string, thresholdPercent int, logMgr *applog.Manager) (bool, string) {
	return backupDiskSpaceExceededWithUsage(backupDir, thresholdPercent, logMgr, diskFreeAndUsedPercent)
}

func backupDiskSpaceExceededWithUsage(backupDir string, thresholdPercent int, logMgr *applog.Manager, usage func(string) (uint64, int, error)) (bool, string) {
	free, usedPercent, err := usage(backupDir)
	if err != nil {
		// Free-space check unavailable on this platform/filesystem: don't block backups.
		return false, ""
	}
	threshold := thresholdPercent
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}

	var mostRecentSize int64
	if fulls, lerr := listFullBackups(backupDir); lerr == nil && len(fulls) > 0 {
		mostRecentSize = fulls[0].size
	}
	insufficientFree := mostRecentSize > 0 && free < uint64(2*mostRecentSize)

	if !insufficientFree && usedPercent <= threshold {
		return false, ""
	}

	reason := fmt.Sprintf("disk usage %d%% exceeds threshold %d%% (free=%d bytes)", usedPercent, threshold, free)
	if logMgr != nil {
		logMgr.WriteAuditEvent("", "backup.skipped_disk_full", "backup", "error", "failure", "", map[string]any{
			"free_bytes":         free,
			"disk_usage_percent": usedPercent,
			"threshold_percent":  threshold,
		})
	}
	return true, reason
}

// notifyBackupComplete sends the AI.md PART 17 backup_complete email when the
// backup_complete event is enabled. backupFile must exist on disk so its size
// can be read; failures to stat it are logged but never block the caller.
func notifyBackupComplete(cfg *config.AppConfig, emailMgr *email.EmailManager, projectName, backupFile string) {
	if emailMgr == nil || !emailMgr.IsEnabled() || !cfg.Notify.Email.Events.BackupComplete {
		return
	}
	size := ""
	if info, err := os.Stat(backupFile); err == nil {
		size = commonformat.Size(uint64(info.Size()), cfg.Server.I18n.DefaultLanguage)
	}
	sendOperatorEmail(cfg, emailMgr, "backup_complete", map[string]string{
		"app_name": projectName,
		"app_url":  cfg.Server.BaseURL,
		"filename": filepath.Base(backupFile),
		"size":     size,
		"time":     time.Now().Format(time.RFC3339),
	})
}

// notifyBackupFailed sends the AI.md PART 17 backup_failed email when the
// backup_failed event is enabled. Reports whether the email was actually
// dispatched so the caller can suppress the scheduler_error email for the
// same execution, per AI.md PART 17's operator notification table.
func notifyBackupFailed(cfg *config.AppConfig, emailMgr *email.EmailManager, projectName string, backupErr error) bool {
	if emailMgr == nil || !emailMgr.IsEnabled() || !cfg.Notify.Email.Events.BackupFailed {
		return false
	}
	return sendOperatorEmail(cfg, emailMgr, "backup_failed", map[string]string{
		"app_name": projectName,
		"app_url":  cfg.Server.BaseURL,
		"error":    backupErr.Error(),
		"time":     time.Now().Format(time.RFC3339),
	})
}
