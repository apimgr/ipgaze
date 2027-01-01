//go:build linux || darwin || freebsd

package run

import (
	"errors"
	"os"
	"syscall"
)

func lockInstanceFile(file *os.File, exclusive bool) error {
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return errInstanceAlreadyRunning
		}
		return err
	}
	return nil
}

func upgradeInstanceFile(file *os.File) error {
	return lockInstanceFile(file, true)
}

func downgradeInstanceFile(file *os.File) error {
	return lockInstanceFile(file, false)
}

func unlockInstanceFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
