package svcmgr

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/apimgr/ipgaze/src/serviceaccount"
)

func TestRemoveOwnedSystemAccountUsesLinuxProvider(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "account.marker")
	if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 220}); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 220, ok: true}, accountIdentity{gid: 220, ok: true}, nil
	}, func(command string, args ...string) error {
		calls = append(calls, append([]string{command}, args...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"userdel", "ipgaze"}, {"groupdel", "ipgaze"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %#v, want %#v", calls, want)
	}
	if _, owned, err := serviceaccount.ReadMarker(marker); err != nil || owned {
		t.Fatalf("ownership marker remains: owned=%v err=%v", owned, err)
	}
}

func TestRemoveOwnedSystemAccountUsesMacOSProvider(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "account.marker")
	if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 220}); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	err := removeOwnedSystemAccount(marker, "ipgaze", "darwin", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 220, ok: true}, accountIdentity{gid: 220, ok: true}, nil
	}, func(command string, args ...string) error {
		calls = append(calls, append([]string{command}, args...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"dscl", ".", "-delete", "/Users/ipgaze"},
		{"dscl", ".", "-delete", "/Groups/ipgaze"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %#v, want %#v", calls, want)
	}
}

func TestRemoveOwnedSystemAccountRemovesOnlyCreatedGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "account.marker")
	if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 221, GroupCreated: true}); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 221, ok: true}, accountIdentity{gid: 221, ok: true}, nil
	}, func(command string, args ...string) error {
		calls = append(calls, append([]string{command}, args...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"groupdel", "ipgaze"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %#v, want %#v", calls, want)
	}
}

func TestRemoveOwnedSystemAccountRemovesOnlyCreatedUser(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "account.marker")
	if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 221, UserCreated: true}); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 221, ok: true}, accountIdentity{gid: 221, ok: true}, nil
	}, func(command string, args ...string) error {
		calls = append(calls, append([]string{command}, args...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"userdel", "ipgaze"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands = %#v, want %#v", calls, want)
	}
}

func TestRemoveSystemAccountFailsClosedWithoutOwnership(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "missing.marker")
	called := false
	err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 220, ok: true}, accountIdentity{gid: 220, ok: true}, nil
	}, func(string, ...string) error { called = true; return nil })
	if err != nil || called {
		t.Fatalf("missing marker removed account: called=%v err=%v", called, err)
	}
}

func TestRemoveSystemAccountRejectsCorruptOrMismatchedOwnership(t *testing.T) {
	t.Run("corrupt marker", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "account.marker")
		if err := os.WriteFile(marker, []byte("invalid"), 0o600); err != nil {
			t.Fatal(err)
		}
		called := false
		err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
			return accountIdentity{uid: 220, gid: 220, ok: true}, accountIdentity{gid: 220, ok: true}, nil
		}, func(string, ...string) error { called = true; return nil })
		if err == nil || called {
			t.Fatalf("corrupt marker did not fail closed: called=%v err=%v", called, err)
		}
	})
	t.Run("reused account mismatch", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "account.marker")
		if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 220}); err != nil {
			t.Fatal(err)
		}
		called := false
		err := removeOwnedSystemAccount(marker, "ipgaze", "linux", func(string) (accountIdentity, accountIdentity, error) {
			return accountIdentity{uid: 221, gid: 221, ok: true}, accountIdentity{gid: 221, ok: true}, nil
		}, func(string, ...string) error { called = true; return nil })
		if err == nil || called {
			t.Fatalf("mismatched account did not fail closed: called=%v err=%v", called, err)
		}
	})
}

func TestRemoveSystemAccountRetainsMarkerWhenProviderFails(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "account.marker")
	if err := serviceaccount.WriteMarker(marker, serviceaccount.Marker{UID: 220, GID: 220}); err != nil {
		t.Fatal(err)
	}
	providerErr := errors.New("provider failure")
	err := removeOwnedSystemAccount(marker, "ipgaze", "darwin", func(string) (accountIdentity, accountIdentity, error) {
		return accountIdentity{uid: 220, gid: 220, ok: true}, accountIdentity{gid: 220, ok: true}, nil
	}, func(string, ...string) error { return providerErr })
	if !errors.Is(err, providerErr) {
		t.Fatalf("error = %v, want provider failure", err)
	}
	if _, owned, err := serviceaccount.ReadMarker(marker); err != nil || !owned {
		t.Fatalf("marker lost after failed provider: owned=%v err=%v", owned, err)
	}
}
