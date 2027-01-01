//go:build windows
// +build windows

package updater

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// replaceBinary replaces the running binary on Windows.
// Windows cannot rename over a running executable, so:
// 1. The current binary is renamed to <path>.old.
// 2. The new binary is moved into the original path.
// 3. The .old file is scheduled for deletion on next reboot.
func replaceBinary(currentPath, newBinaryPath string) error {
	return replaceBinaryWithService(currentPath, newBinaryPath, false)
}

func replaceBinaryWithService(currentPath, newBinaryPath string, windowsService bool) error {
	release, err := lockManualUpdateParents(currentPath)
	if err != nil {
		return fmt.Errorf("lock Windows update path: %w", err)
	}
	defer release()
	if err := validateManualUpdateTargetWithService(currentPath, windowsService); err != nil {
		return fmt.Errorf("revalidate Windows update target before replacement: %w", err)
	}
	oldPath := currentPath + ".old"

	os.Remove(oldPath)

	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("failed to rename current binary: %w", err)
	}

	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		os.Rename(oldPath, currentPath)
		return fmt.Errorf("failed to move new binary: %w", err)
	}

	if err := scheduleDeleteOnReboot(oldPath, windows.MoveFileEx); err != nil {
		log.Printf("WARN updater: could not schedule prior binary deletion: %v", err)
	}

	return nil
}

func scheduleDeleteOnReboot(path string, moveFileEx func(*uint16, *uint16, uint32) error) error {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode prior binary path: %w", err)
	}
	if err := moveFileEx(pathPointer, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); err != nil {
		return fmt.Errorf("schedule prior binary deletion: %w", err)
	}
	return nil
}

func lockManualUpdateParents(currentPath string) (func(), error) {
	absolute, err := filepath.Abs(currentPath)
	if err != nil {
		return nil, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return nil, errors.New("manual update path has no volume")
	}
	volumeRoot := volume + string(filepath.Separator)
	relativeParent, err := filepath.Rel(volumeRoot, filepath.Dir(absolute))
	if err != nil || relativeParent == ".." || strings.HasPrefix(relativeParent, ".."+string(filepath.Separator)) {
		return nil, errors.New("manual update parent escapes its volume")
	}
	handles := make([]windows.Handle, 0, 8)
	closeHandles := func() {
		for index := len(handles) - 1; index >= 0; index-- {
			_ = windows.CloseHandle(handles[index])
		}
	}
	shareMode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	parent, err := openDirectoryNoFollowWithShare(volumeRoot, shareMode)
	if err != nil {
		return nil, err
	}
	handles = append(handles, parent)
	if relativeParent != "." {
		for _, component := range strings.Split(relativeParent, string(filepath.Separator)) {
			if component == "" || component == "." {
				continue
			}
			next, openErr := openChildNoFollowWithShare(parent, component, true, shareMode)
			if openErr != nil {
				closeHandles()
				return nil, openErr
			}
			handles = append(handles, next)
			parent = next
		}
	}
	return closeHandles, nil
}

func validateManualUpdateTarget(currentPath string) error {
	return validateManualUpdateTargetWithService(currentPath, false)
}

func validateManualUpdateTargetWithService(currentPath string, allowService bool) error {
	absolute, err := filepath.Abs(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed executable path: %w", err)
	}
	fileOwner, fileIsDir, fileSecurity, err := windowsPathOwner(absolute, false)
	if err != nil {
		return fmt.Errorf("inspect installed executable: %w", err)
	}
	if fileIsDir {
		return errors.New("manual update target is not a regular executable file")
	}
	directory := filepath.Dir(absolute)
	directoryOwner, directoryIsDir, directorySecurity, err := windowsPathOwner(directory, true)
	if err != nil {
		return fmt.Errorf("inspect executable directory: %w", err)
	}
	if !directoryIsDir {
		return errors.New("manual update executable parent is not a directory")
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("resolve current Windows user: %w", err)
	}
	service, servicePath, err := openInstalledWindowsService()
	if err != nil {
		return err
	}
	if service != nil {
		defer service.Close()
		if !strings.EqualFold(filepath.Clean(servicePath), filepath.Clean(absolute)) {
			return errors.New("manual update target does not match the installed Windows service executable")
		}
		if !windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("updating the Windows service requires an elevated administrator process")
		}
		admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			return fmt.Errorf("resolve Windows Administrators owner: %w", err)
		}
		system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			return fmt.Errorf("resolve Windows SYSTEM owner: %w", err)
		}
		if !windowsOwnerIsProtected(fileOwner, admins, system, user.User.Sid, true) || !windowsOwnerIsProtected(directoryOwner, admins, system, user.User.Sid, true) {
			return errors.New("Windows service update requires an Administrator- or SYSTEM-owned executable and directory")
		}
		serviceSID, _, _, err := windows.LookupSID("", `NT SERVICE\ipgaze`)
		if err != nil {
			return fmt.Errorf("resolve Windows service account SID: %w", err)
		}
		trustedInstaller, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
		if err != nil {
			return fmt.Errorf("resolve Windows TrustedInstaller SID: %w", err)
		}
		if err := validateManualUpdateAncestors(absolute, user.User.Sid, admins, system, trustedInstaller, serviceSID); err != nil {
			return err
		}
		if err := validateWindowsObjectACL(directorySecurity, serviceSID); err != nil {
			return err
		}
		if err := validateWindowsObjectACL(fileSecurity, serviceSID); err != nil {
			return err
		}
		if allowService {
			return nil
		}
		return errors.New("Windows service updates require the SCM readiness and rollback handoff")
	}
	if allowService {
		return errors.New("SCM update was requested but the Windows service is not installed")
	}

	if !fileOwner.Equals(user.User.Sid) || !directoryOwner.Equals(user.User.Sid) {
		return errors.New("per-user Windows update requires an executable and directory owned by the current user")
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("resolve Windows Administrators owner: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("resolve Windows SYSTEM owner: %w", err)
	}
	trustedInstaller, _, _, err := windows.LookupSID("", `NT SERVICE\TrustedInstaller`)
	if err != nil {
		return fmt.Errorf("resolve Windows TrustedInstaller SID: %w", err)
	}
	if err := validateManualUpdateAncestors(absolute, user.User.Sid, admins, system, trustedInstaller, nil); err != nil {
		return err
	}
	if err := validateWindowsObjectACL(directorySecurity, nil); err != nil {
		return err
	}
	if err := validateWindowsObjectACL(fileSecurity, nil); err != nil {
		return err
	}
	probe, err := os.CreateTemp(directory, ".ipgaze-update-permission-*")
	if err != nil {
		return fmt.Errorf("per-user Windows update directory is not writable: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return fmt.Errorf("close Windows update permission probe: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return fmt.Errorf("remove Windows update permission probe: %w", err)
	}
	return nil
}

func openInstalledWindowsService() (*mgr.Service, string, error) {
	managerHandle, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, "", fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer windows.CloseServiceHandle(managerHandle)
	serviceName, err := windows.UTF16PtrFromString("ipgaze")
	if err != nil {
		return nil, "", err
	}
	serviceHandle, err := windows.OpenService(managerHandle, serviceName, windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("inspect installed Windows service: %w", err)
	}
	service := &mgr.Service{Name: "ipgaze", Handle: serviceHandle}
	configuration, err := service.Config()
	if err != nil {
		_ = service.Close()
		return nil, "", fmt.Errorf("read installed Windows service configuration: %w", err)
	}
	return service, windowsServiceExecutable(configuration.BinaryPathName), nil
}

func windowsServiceExecutable(binaryPath string) string {
	binaryPath = strings.TrimSpace(binaryPath)
	if strings.HasPrefix(binaryPath, `"`) {
		if end := strings.Index(binaryPath[1:], `"`); end >= 0 {
			return binaryPath[1 : end+1]
		}
	}
	fields := strings.Fields(binaryPath)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func windowsPathOwner(path string, directory bool) (*windows.SID, bool, *windows.SECURITY_DESCRIPTOR, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, false, nil, err
	}
	volume := filepath.VolumeName(absolute)
	if volume == "" {
		return nil, false, nil, errors.New("manual update path has no volume")
	}
	volumeRoot := volume + string(filepath.Separator)
	relative, err := filepath.Rel(volumeRoot, absolute)
	if err != nil {
		return nil, false, nil, errors.New("manual update path cannot be resolved beneath its volume")
	}
	components := strings.Split(relative, string(filepath.Separator))
	if len(components) == 0 || components[len(components)-1] == "" {
		return nil, false, nil, errors.New("manual update path has no final component")
	}
	parent, err := openDirectoryNoFollow(volumeRoot)
	if err != nil {
		return nil, false, nil, err
	}
	defer func() { _ = windows.CloseHandle(parent) }()
	for _, component := range components[:len(components)-1] {
		if component == "" || component == "." {
			continue
		}
		next, openErr := openChildNoFollow(parent, component, true)
		if openErr != nil {
			return nil, false, nil, openErr
		}
		_ = windows.CloseHandle(parent)
		parent = next
	}
	fileHandle, err := openChildNoFollow(parent, components[len(components)-1], directory)
	if err != nil {
		return nil, false, nil, err
	}
	defer windows.CloseHandle(fileHandle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(fileHandle, &info); err != nil {
		return nil, false, nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, false, nil, errors.New("manual update paths cannot contain reparse points")
	}
	if !directory && (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0) {
		return nil, false, nil, errors.New("manual update target is not a regular executable file")
	}
	security, err := windows.GetSecurityInfo(fileHandle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, false, nil, err
	}
	owner, _, err := security.Owner()
	if err != nil {
		return nil, false, nil, err
	}
	return owner, info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0, security, nil
}

func windowsOwnerIsProtected(owner, admins, system, currentUser *windows.SID, elevated bool) bool {
	return owner != nil && (owner.Equals(admins) || owner.Equals(system) || elevated && currentUser != nil && owner.Equals(currentUser))
}

func validateManualUpdateAncestors(path string, currentUser, admins, system, trustedInstaller, serviceSID *windows.SID) error {
	volumeRoot := filepath.VolumeName(path) + string(filepath.Separator)
	relativeParent, err := filepath.Rel(volumeRoot, filepath.Dir(path))
	if err != nil || relativeParent == ".." || strings.HasPrefix(relativeParent, ".."+string(filepath.Separator)) {
		return errors.New("manual update parent escapes its volume")
	}
	current := volumeRoot
	if err := validateManualUpdateAncestor(current, currentUser, admins, system, trustedInstaller, serviceSID); err != nil {
		return err
	}
	if relativeParent == "." {
		return nil
	}
	for _, component := range strings.Split(relativeParent, string(filepath.Separator)) {
		if component == "" || component == "." {
			continue
		}
		current = filepath.Join(current, component)
		if err := validateManualUpdateAncestor(current, currentUser, admins, system, trustedInstaller, serviceSID); err != nil {
			return err
		}
	}
	return nil
}

func validateManualUpdateAncestor(path string, currentUser, admins, system, trustedInstaller, serviceSID *windows.SID) error {
	owner, isDirectory, security, err := windowsPathOwner(path, true)
	if err != nil {
		return fmt.Errorf("inspect Windows update ancestor %q: %w", path, err)
	}
	if !isDirectory || !windowsOwnerIsTrusted(owner, currentUser, admins, system, trustedInstaller) {
		return fmt.Errorf("Windows update ancestor %q has an untrusted owner or type", path)
	}
	if err := validateWindowsObjectACL(security, serviceSID); err != nil {
		return fmt.Errorf("Windows update ancestor %q: %w", path, err)
	}
	return nil
}

func windowsOwnerIsTrusted(owner, currentUser, admins, system, trustedInstaller *windows.SID) bool {
	return owner != nil && (currentUser != nil && owner.Equals(currentUser) || admins != nil && owner.Equals(admins) || system != nil && owner.Equals(system) || trustedInstaller != nil && owner.Equals(trustedInstaller))
}

func validateWindowsObjectACL(security *windows.SECURITY_DESCRIPTOR, serviceSID *windows.SID) error {
	if security == nil {
		return errors.New("Windows update security cannot be verified")
	}
	acl, _, err := security.DACL()
	if err != nil {
		return fmt.Errorf("read Windows update ACL: %w", err)
	}
	if acl == nil || acl.AceCount == 0 {
		return errors.New("Windows update path has a permissive ACL")
	}
	world, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return fmt.Errorf("resolve Everyone SID: %w", err)
	}
	authenticated, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		return fmt.Errorf("resolve Authenticated Users SID: %w", err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return fmt.Errorf("resolve Users SID: %w", err)
	}
	serviceGroup, err := windows.CreateWellKnownSid(windows.WinServiceSid)
	if err != nil {
		return fmt.Errorf("resolve Service SID: %w", err)
	}
	untrusted := []*windows.SID{serviceGroup, world, authenticated, users}
	if serviceSID != nil {
		untrusted = append(untrusted, serviceSID)
	}
	const directoryWriteMask = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | windows.GENERIC_WRITE | windows.GENERIC_ALL | 0x40
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return fmt.Errorf("read Windows update ACL entry: %w", err)
		}
		header := (*windows.ACE_HEADER)(unsafe.Pointer(ace))
		if header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("Windows update path contains an ACL entry that cannot be verified safely")
		}
		if ace.Mask&directoryWriteMask == 0 {
			continue
		}
		sidAddress := uintptr(unsafe.Pointer(ace)) + unsafe.Offsetof(windows.ACCESS_ALLOWED_ACE{}.SidStart)
		principal := (*windows.SID)(unsafe.Pointer(sidAddress))
		for _, sid := range untrusted {
			if principal.Equals(sid) {
				return errors.New("Windows update path grants write access to the service account or untrusted users")
			}
		}
	}
	return nil
}

func createProtectedReplacementDir(string) (string, error) {
	return "", fmt.Errorf("automatic updates are disabled on Windows")
}

// restartSelf starts a new instance of the binary and exits (Windows).
// Windows does not support exec(2)-style replacement, so the current process
// spawns a child and then exits.
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start new process: %w", err)
	}

	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}

func restartServer() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := serverRestartArgs(os.Args)
	if len(args) > 0 {
		args = args[1:]
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start updated server: %w", err)
	}
	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}

func writeAttemptMarker(dataDir, version string) error {
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return fmt.Errorf("create update marker directory: %w", err)
	}
	path := filepath.Join(updateDir, version+".attempt")
	if err := writePrivateMarker(path, version); err != nil {
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	owner, err := stagedUpdateOwnerSID()
	if err != nil {
		cleanupErr := os.Remove(path)
		if os.IsNotExist(cleanupErr) {
			cleanupErr = nil
		} else if cleanupErr != nil {
			cleanupErr = fmt.Errorf("remove failed update attempt marker: %w", cleanupErr)
		}
		return errors.Join(fmt.Errorf("resolve Windows update marker owner: %w", err), cleanupErr)
	}
	if owner == nil {
		return nil
	}
	output, err := exec.Command("icacls.exe", path, "/setowner", `NT SERVICE\ipgaze`).CombinedOutput()
	if err != nil {
		cleanupErr := os.Remove(path)
		if os.IsNotExist(cleanupErr) {
			cleanupErr = nil
		} else if cleanupErr != nil {
			cleanupErr = fmt.Errorf("remove failed update attempt marker: %w", cleanupErr)
		}
		return errors.Join(fmt.Errorf("set update attempt marker owner: %w: %s", err, strings.TrimSpace(string(output))), cleanupErr)
	}
	return nil
}

func setWindowsServiceUpdateMarkerOwner(path string) error {
	owner, err := stagedUpdateOwnerSID()
	if err != nil {
		return fmt.Errorf("resolve Windows update marker owner: %w", err)
	}
	if owner == nil {
		return errors.New("Windows service account is unavailable for update marker ownership")
	}
	output, err := exec.Command("icacls.exe", path, "/setowner", `NT SERVICE\ipgaze`).CombinedOutput()
	if err != nil {
		return fmt.Errorf("set Windows update marker owner: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func replacePrivateFile(sourcePath, destinationPath string) error {
	source, err := windows.UTF16PtrFromString(sourcePath)
	if err != nil {
		return fmt.Errorf("encode private source path: %w", err)
	}
	destination, err := windows.UTF16PtrFromString(destinationPath)
	if err != nil {
		return fmt.Errorf("encode private destination path: %w", err)
	}
	if err := windows.MoveFileEx(source, destination, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("atomically replace private file: %w", err)
	}
	return nil
}
