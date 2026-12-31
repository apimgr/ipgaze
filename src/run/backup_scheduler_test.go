package run

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/config"
	"gopkg.in/yaml.v3"
)

func TestCreateBackupTempDirUsesCacheTmp(t *testing.T) {
	cacheDir := t.TempDir()
	tmpDir, err := createBackupTempDir(cacheDir)
	if err != nil {
		t.Fatalf("createBackupTempDir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if filepath.Dir(tmpDir) != filepath.Join(cacheDir, "tmp") {
		t.Fatalf("backup temp dir = %q, want under %q", tmpDir, filepath.Join(cacheDir, "tmp"))
	}
	info, err := os.Stat(tmpDir)
	if err != nil {
		t.Fatalf("stat backup temp dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("backup temp dir permissions = %04o, want 0700", info.Mode().Perm())
	}
	if _, err := createBackupTempDir(""); err == nil {
		t.Fatal("createBackupTempDir accepted an empty cache path")
	}
}

func TestScheduledBackupCreatesVerifiedFullAndIncremental(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	dbDir := filepath.Join(root, "db")
	backupDir := filepath.Join(root, "backups")
	for _, dir := range []string{configDir, dataDir, dbDir, backupDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Database.Driver = "sqlite"
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	writeConfig := func() {
		t.Helper()
		contents, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(contents, &document); err != nil {
			t.Fatalf("unmarshal config: %v", err)
		}
		removeNullConfigNodes(document.Content[0])
		contents, err = yaml.Marshal(&document)
		if err != nil {
			t.Fatalf("marshal normalized config: %v", err)
		}
		if err := os.WriteFile(filepath.Join(configDir, "server.yml"), contents, 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	writeConfig()

	t0 := time.Date(2026, 11, 7, 2, 0, 0, 0, time.UTC)
	fullSnapshot, err := prepareScheduledBackupSnapshot(cfg, configDir, dataDir, dbDir, false, false)
	if err != nil {
		t.Fatalf("prepare full snapshot: %v", err)
	}
	fullPath := filepath.Join(backupDir, "ipgaze_backup_2026-11-07.tar.gz")
	if err := maintenanceBackupAtWithSnapshot(cfg, configDir, dataDir, dbDir, fullPath, false, false, false, t0, "", fullSnapshot, nil, true); err != nil {
		t.Fatalf("create full backup: %v", err)
	}
	fullRaw, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatalf("read full backup: %v", err)
	}
	fullManifest, err := readBackupManifest(fullRaw)
	if err != nil || fullManifest["type"] != "full" {
		t.Fatalf("full manifest type = %v, err=%v", fullManifest["type"], err)
	}
	manifestFiles, err := parseBackupFileManifest(fullManifest["files"])
	if err != nil {
		t.Fatalf("parse full manifest file list: %v", err)
	}
	foundSecrets := false
	for _, file := range manifestFiles {
		if file.Path == "app_secrets.json" {
			foundSecrets = true
			break
		}
	}
	if !foundSecrets {
		t.Fatal("full backup manifest omits app_secrets.json")
	}
	restoredFiles := t.TempDir()
	if err := extractBackupArchive(fullRaw, restoredFiles); err != nil {
		t.Fatalf("extract full backup: %v", err)
	}
	if _, err := readBackupAppSecrets(stagedBackupPath(t, restoredFiles, "app_secrets.json")); err != nil {
		t.Fatalf("read backed-up app secrets: %v", err)
	}

	cfg.Server.FQDN = "backup.example"
	writeConfig()
	incrementalSnapshot, err := prepareScheduledBackupSnapshot(cfg, configDir, dataDir, dbDir, false, false)
	if err != nil {
		t.Fatalf("prepare incremental snapshot: %v", err)
	}
	incrementalPath := filepath.Join(backupDir, "ipgaze-daily.tar.gz")
	if err := maintenanceBackupAtWithSnapshot(cfg, configDir, dataDir, dbDir, incrementalPath, false, false, false, t0.Add(24*time.Hour), fullPath, incrementalSnapshot, nil, true); err != nil {
		t.Fatalf("create incremental backup: %v", err)
	}
	incrementalRaw, err := os.ReadFile(incrementalPath)
	if err != nil {
		t.Fatalf("read incremental backup: %v", err)
	}
	incrementalManifest, err := readBackupManifest(incrementalRaw)
	if err != nil {
		t.Fatalf("read incremental manifest: %v", err)
	}
	if incrementalManifest["type"] != "incremental" || incrementalManifest["base_backup"] != filepath.Base(fullPath) {
		t.Fatalf("incremental manifest = %#v", incrementalManifest)
	}
}

func removeNullConfigNodes(node *yaml.Node) {
	if node.Kind == yaml.MappingNode {
		content := node.Content[:0]
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if value.Tag == "!!null" {
				continue
			}
			removeNullConfigNodes(value)
			content = append(content, key, value)
		}
		node.Content = content
		return
	}
	for _, child := range node.Content {
		removeNullConfigNodes(child)
	}
}
