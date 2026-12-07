//go:build windows
// +build windows

package updater

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows/svc"
)

func TestWaitForWindowsServiceState(t *testing.T) {
	states := []svc.State{svc.StopPending, svc.Stopped}
	queries := 0
	query := func() (svc.Status, error) {
		state := states[queries]
		queries++
		return svc.Status{State: state}, nil
	}

	if err := waitForWindowsServiceState(query, svc.Stopped); err != nil {
		t.Fatalf("waitForWindowsServiceState() error = %v", err)
	}
	if queries != 2 {
		t.Fatalf("SCM queried %d times, want 2", queries)
	}
}

func TestWaitForWindowsServiceStateReturnsQueryError(t *testing.T) {
	wantErr := errors.New("SCM query failed")
	query := func() (svc.Status, error) {
		return svc.Status{}, wantErr
	}
	if err := waitForWindowsServiceState(query, svc.Stopped); !errors.Is(err, wantErr) {
		t.Fatalf("waitForWindowsServiceState() error = %v, want %v", err, wantErr)
	}
}
