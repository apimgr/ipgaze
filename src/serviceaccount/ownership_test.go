package serviceaccount

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadMarkerMissingIsNotOwned(t *testing.T) {
	marker, owned, err := ReadMarker(filepath.Join(t.TempDir(), "missing"))
	if err != nil || owned || marker != (Marker{}) {
		t.Fatalf("missing marker = %#v, %t, %v", marker, owned, err)
	}
}

func TestWriteAndReadMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-account")
	want := Marker{UID: 321, GID: 321, UserCreated: true, GroupCreated: true}
	if err := WriteMarker(path, want); err != nil {
		t.Fatal(err)
	}
	got, owned, err := ReadMarker(path)
	if err != nil || !owned || got != want {
		t.Fatalf("marker = %#v, %t, %v; want %#v, true", got, owned, err, want)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("marker permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestReadMarkerVersionOneOwnsBothCreatedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-account")
	if err := os.WriteFile(path, []byte("version=1\nuid=321\ngid=322\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, owned, err := ReadMarker(path)
	want := Marker{UID: 321, GID: 322, UserCreated: true, GroupCreated: true}
	if err != nil || !owned || got != want {
		t.Fatalf("version-1 marker = %#v, %t, %v; want %#v", got, owned, err, want)
	}
}

func TestWriteAndReadPartialOwnershipMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-account")
	want := Marker{UID: 321, GID: 322, GroupCreated: true}
	if err := WriteMarker(path, want); err != nil {
		t.Fatal(err)
	}
	got, owned, err := ReadMarker(path)
	if err != nil || !owned || got != want {
		t.Fatalf("partial marker = %#v, %t, %v; want %#v", got, owned, err, want)
	}
}

func TestReadMarkerRejectsCorruptMarker(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "service-account")
	if err := os.WriteFile(path, []byte("version=1\nuid=not-a-number\ngid=321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, owned, err := ReadMarker(path); err == nil || owned {
		t.Fatalf("corrupt marker accepted: owned=%t err=%v", owned, err)
	}
}

func TestReadMarkerRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	link := filepath.Join(directory, "service-account")
	if err := os.WriteFile(target, []byte("version=1\nuid=321\ngid=321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, owned, err := ReadMarker(link); err == nil || owned {
		t.Fatalf("symlink marker accepted: owned=%t err=%v", owned, err)
	}
}
