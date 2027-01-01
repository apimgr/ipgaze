//go:build windows

package updater

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestScheduleDeleteOnRebootPassesPathAndFlag(t *testing.T) {
	const path = `C:\Users\operator\ipgaze-cli.exe.old`
	called := false
	err := scheduleDeleteOnReboot(path, func(source, destination *uint16, flags uint32) error {
		called = true
		if got := windows.UTF16PtrToString(source); got != path {
			t.Errorf("scheduled source = %q, want %q", got, path)
		}
		if destination != nil {
			t.Errorf("scheduled destination = %v, want nil for deletion", destination)
		}
		if flags != windows.MOVEFILE_DELAY_UNTIL_REBOOT {
			t.Errorf("scheduled flags = %d, want MOVEFILE_DELAY_UNTIL_REBOOT", flags)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scheduleDeleteOnReboot: %v", err)
	}
	if !called {
		t.Fatal("MoveFileEx callback was not called")
	}
}

func TestScheduleDeleteOnRebootReturnsMoveFailure(t *testing.T) {
	wantErr := errors.New("move failed")
	err := scheduleDeleteOnReboot(`C:\ipgaze-cli.exe.old`, func(*uint16, *uint16, uint32) error {
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("scheduleDeleteOnReboot error = %v, want wrapped %v", err, wantErr)
	}
}
