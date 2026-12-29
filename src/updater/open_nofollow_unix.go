//go:build !windows

package updater

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	dirFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(dirFD), filepath.Dir(path))
	defer func() { _ = directory.Close() }()
	directoryInfo, err := directory.Stat()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged update entry is not a regular file")
	}
	fileOwner, fileOK := info.Sys().(*syscall.Stat_t)
	directoryOwner, directoryOK := directoryInfo.Sys().(*syscall.Stat_t)
	if !fileOK || !directoryOK || fileOwner.Uid != directoryOwner.Uid {
		_ = file.Close()
		return nil, errors.New("staged update file owner does not match its directory")
	}
	return file, nil
}

// VerifyExistingRegularFileAppendNoFollow checks that path names an existing
// regular file that can be opened for append without following a symlink.
func VerifyExistingRegularFileAppendNoFollow(path string) error {
	dirFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(dirFD), filepath.Dir(path))
	defer func() { _ = directory.Close() }()
	fd, err := unix.Openat(int(directory.Fd()), filepath.Base(path), unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("audit path is not a regular file")
	}
	return nil
}

func openAttemptMarkerNoFollow(path string) (*os.File, error) {
	return openRegularFileNoFollow(path)
}

func openStagedUpdateFileNoFollow(path string) (*os.File, error) {
	return openRegularFileNoFollow(path)
}

func pendingRecordModeIsPrivate(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == 0o600
}
