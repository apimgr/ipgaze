//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	return openRegularFileNoFollowAs(path, nil)
}

func openAttemptMarkerNoFollow(path string) (*os.File, error) {
	expectedOwner, err := stagedUpdateOwnerSID()
	if err != nil {
		return nil, err
	}
	return openRegularFileNoFollowAs(path, expectedOwner)
}

func pendingRecordModeIsPrivate(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}

func openStagedUpdateFileNoFollow(path string) (*os.File, error) {
	expectedOwner, err := stagedUpdateOwnerSID()
	if err != nil {
		return nil, err
	}
	return openRegularFileNoFollowAs(path, expectedOwner)
}

func openRegularFileNoFollowAs(path string, expectedOwner *windows.SID) (*os.File, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return nil, errors.New("staged update path has no volume")
	}
	volumeRoot := volume + string(filepath.Separator)
	relativeParent, err := filepath.Rel(volumeRoot, filepath.Dir(absolute))
	if err != nil {
		return nil, errors.New("cannot resolve staged update parent")
	}
	if relativeParent == ".." || strings.HasPrefix(relativeParent, ".."+string(filepath.Separator)) {
		return nil, errors.New("staged update parent escapes its volume")
	}

	directoryHandle, err := openDirectoryNoFollow(volumeRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(directoryHandle) }()
	if relativeParent != "." {
		for _, component := range strings.Split(relativeParent, string(filepath.Separator)) {
			if component == "" || component == "." {
				continue
			}
			next, openErr := openChildNoFollow(directoryHandle, component, true)
			if openErr != nil {
				return nil, openErr
			}
			_ = windows.CloseHandle(directoryHandle)
			directoryHandle = next
		}
	}

	if expectedOwner == nil {
		security, err := windows.GetSecurityInfo(directoryHandle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return nil, err
		}
		expectedOwner, _, err = security.Owner()
		if err != nil {
			return nil, err
		}
	}
	fileHandle, err := openChildNoFollow(directoryHandle, filepath.Base(absolute), false)
	if err != nil {
		return nil, err
	}
	fileSecurity, err := windows.GetSecurityInfo(fileHandle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(fileHandle)
		return nil, err
	}
	fileOwner, _, err := fileSecurity.Owner()
	if err != nil {
		_ = windows.CloseHandle(fileHandle)
		return nil, err
	}
	if !fileOwner.Equals(expectedOwner) {
		_ = windows.CloseHandle(fileHandle)
		return nil, errors.New("staged update file owner does not match the expected account")
	}
	file := os.NewFile(uintptr(fileHandle), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged update entry is not a regular file")
	}
	return file, nil
}

func openDirectoryNoFollow(path string) (windows.Handle, error) {
	return openDirectoryNoFollowWithShare(path, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

func openDirectoryNoFollowWithShare(path string, shareMode uint32) (windows.Handle, error) {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(
		pointer,
		windows.GENERIC_READ,
		shareMode,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, err
	}
	if err := validateDirectoryHandle(handle); err != nil {
		_ = windows.CloseHandle(handle)
		return 0, err
	}
	return handle, nil
}

func openChildNoFollow(parent windows.Handle, name string, directory bool) (windows.Handle, error) {
	return openChildNoFollowWithShare(parent, name, directory, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

func openChildNoFollowWithShare(parent windows.Handle, name string, directory bool, shareMode uint32) (windows.Handle, error) {
	return openChildNoFollowWithAccess(parent, name, directory, shareMode, windows.FILE_GENERIC_READ)
}

func openChildNoFollowWithAccess(parent windows.Handle, name string, directory bool, shareMode, access uint32) (windows.Handle, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	attributes := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	var allocationSize int64
	if err := windows.NtCreateFile(
		&handle,
		access,
		attributes,
		&status,
		&allocationSize,
		0,
		shareMode,
		windows.FILE_OPEN,
		options,
		0,
		0,
	); err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return 0, errors.New("staged update path contains a reparse point")
	}
	if directory && info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(handle)
		return 0, errors.New("staged update parent is not a directory")
	}
	return handle, nil
}

// VerifyExistingRegularFileAppendNoFollow checks that path names an existing
// regular file that can be opened for append without following a reparse point.
func VerifyExistingRegularFileAppendNoFollow(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return errors.New("audit path has no volume")
	}
	volumeRoot := volume + string(filepath.Separator)
	relativeParent, err := filepath.Rel(volumeRoot, filepath.Dir(absolute))
	if err != nil || relativeParent == ".." || strings.HasPrefix(relativeParent, ".."+string(filepath.Separator)) {
		return errors.New("audit parent escapes its volume")
	}
	parent, err := openDirectoryNoFollow(volumeRoot)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(parent) }()
	if relativeParent != "." {
		for _, component := range strings.Split(relativeParent, string(filepath.Separator)) {
			if component == "" || component == "." {
				continue
			}
			next, openErr := openChildNoFollow(parent, component, true)
			if openErr != nil {
				return openErr
			}
			_ = windows.CloseHandle(parent)
			parent = next
		}
	}
	file, err := openChildNoFollowWithAccess(parent, filepath.Base(absolute), false,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_APPEND_DATA|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(file) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(file, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return errors.New("audit path is not a regular file")
	}
	return nil
}

func validateDirectoryHandle(handle windows.Handle) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("staged update parent is not a regular directory")
	}
	return nil
}

func stagedUpdateOwnerSID() (*windows.SID, error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService("ipgaze")
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect Windows service account: %w", err)
	}
	defer service.Close()
	configuration, err := service.Config()
	if err != nil {
		return nil, fmt.Errorf("read Windows service account: %w", err)
	}
	const expectedAccount = `NT SERVICE\ipgaze`
	if !strings.EqualFold(configuration.ServiceStartName, expectedAccount) {
		return nil, fmt.Errorf("Windows service account does not match %s", expectedAccount)
	}
	owner, _, _, err := windows.LookupSID("", configuration.ServiceStartName)
	if err != nil {
		return nil, fmt.Errorf("resolve Windows service account: %w", err)
	}
	return owner, nil
}
