//go:build windows

package run

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func lockInstanceFile(file *os.File, exclusive bool) error {
	var overlapped windows.Overlapped
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &overlapped)
	if err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return errInstanceAlreadyRunning
		}
		return err
	}
	return nil
}

func upgradeInstanceFile(file *os.File) error {
	if err := unlockInstanceFile(file); err != nil {
		return err
	}
	return lockInstanceFile(file, true)
}

func downgradeInstanceFile(file *os.File) error {
	if err := unlockInstanceFile(file); err != nil {
		return err
	}
	return lockInstanceFile(file, false)
}

func unlockInstanceFile(file *os.File) error {
	var overlapped windows.Overlapped
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
}
