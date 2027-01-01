package run

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var errInstanceAlreadyRunning = errors.New("already running")

type instanceFileLock struct {
	file      *os.File
	exclusive bool
}

func acquireInstanceFileLock(path string) (*instanceFileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create instance lock directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("instance lock path is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect instance lock: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open instance lock: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspect opened instance lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("instance lock is not a regular file")
	}
	pathInfo, err := os.Lstat(path)
	if err != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, pathInfo) {
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("verify instance lock path: %w", err)
		}
		return nil, errors.New("instance lock path changed or is a symlink")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure instance lock: %w", err)
	}
	if err := lockInstanceFile(file, false); err != nil {
		_ = file.Close()
		if errors.Is(err, errInstanceAlreadyRunning) {
			return nil, err
		}
		return nil, fmt.Errorf("lock instance file: %w", err)
	}
	return &instanceFileLock{file: file}, nil
}

func (lock *instanceFileLock) upgrade() error {
	if lock == nil || lock.file == nil || lock.exclusive {
		return nil
	}
	if err := upgradeInstanceFile(lock.file); err != nil {
		if errors.Is(err, errInstanceAlreadyRunning) {
			return err
		}
		return fmt.Errorf("upgrade instance lock: %w", err)
	}
	lock.exclusive = true
	return nil
}

func (lock *instanceFileLock) downgrade() error {
	if lock == nil || lock.file == nil || !lock.exclusive {
		return nil
	}
	if err := downgradeInstanceFile(lock.file); err != nil {
		return fmt.Errorf("downgrade instance lock: %w", err)
	}
	lock.exclusive = false
	return nil
}

func (lock *instanceFileLock) close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	file := lock.file
	lock.file = nil
	unlockErr := unlockInstanceFile(file)
	closeErr := file.Close()
	return errors.Join(unlockErr, closeErr)
}
