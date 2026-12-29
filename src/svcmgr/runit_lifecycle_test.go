package svcmgr

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDisableRunitServiceStopsThenRemovesScanLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "service")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "scan", appName)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	var got []string
	if err := disableRunitService(link, func(args ...string) error {
		got = append([]string(nil), args...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"down", link}; !reflect.DeepEqual(got, want) {
		t.Fatalf("run args = %#v, want %#v", got, want)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("scan link remains after disable: %v", err)
	}
}

func TestDisableRunitServicePreservesLinkWhenStopFails(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "service")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "scan", appName)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("stop failed")
	if err := disableRunitService(link, func(...string) error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("disable error = %v, want %v", err, wantErr)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("scan link was removed after failed stop: %v", err)
	}
}

func TestDisableRunitServiceAbsentLinkIsNoop(t *testing.T) {
	called := false
	if err := disableRunitService(filepath.Join(t.TempDir(), appName), func(...string) error {
		called = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("runit command called for an absent scan link")
	}
}

func TestDisableRunitServiceRejectsNonSymlink(t *testing.T) {
	link := filepath.Join(t.TempDir(), appName)
	if err := os.WriteFile(link, []byte("operator data"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	if err := disableRunitService(link, func(...string) error {
		called = true
		return nil
	}); err == nil {
		t.Fatal("disable accepted a regular file in the scan path")
	}
	if called {
		t.Fatal("runit command called for a non-symlink path")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("non-symlink path was removed: %v", err)
	}
}
