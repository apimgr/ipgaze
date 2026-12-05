//go:build windows

package updater

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	directoryPtr, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	directoryHandle, err := windows.CreateFile(
		directoryPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(directoryHandle) }()
	var directoryInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(directoryHandle, &directoryInfo); err != nil {
		return nil, err
	}
	if directoryInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || directoryInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, errors.New("staged update parent is not a regular directory")
	}
	directorySecurity, err := windows.GetSecurityInfo(directoryHandle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	directoryOwner, _, err := directorySecurity.Owner()
	if err != nil {
		return nil, err
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update entry is a reparse point")
	}
	fileSecurity, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	fileOwner, _, err := fileSecurity.Owner()
	if err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if !fileOwner.Equals(directoryOwner) {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("staged update file owner does not match its directory")
	}
	file := os.NewFile(uintptr(handle), path)
	fileInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !fileInfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged update entry is not a regular file")
	}
	return file, nil
}
