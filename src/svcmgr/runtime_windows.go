//go:build windows

package svcmgr

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/apimgr/ipgaze/src/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceDisplayName = "IPGaze API"

// IsRunningAsService reports whether the current process is running under the
// Windows Service Control Manager.
func IsRunningAsService() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}

func restartWindowsService() error {
	if !windowsSystemServiceInstalled() {
		return restartWindowsUserTask()
	}
	return withWindowsService(func(service *mgr.Service) error {
		return restartWindowsServiceWith(service.Query, func() error {
			_, err := service.Control(svc.Stop)
			return err
		}, func() error {
			return service.Start()
		}, 60*time.Second, 250*time.Millisecond)
	})
}

func startWindowsService() error {
	if !windowsSystemServiceInstalled() {
		return startWindowsUserTask()
	}
	return withWindowsService(func(service *mgr.Service) error {
		return startWindowsServiceWith(service.Query, func() error {
			return service.Start()
		}, 60*time.Second, 250*time.Millisecond)
	})
}

func stopWindowsService() error {
	if !windowsSystemServiceInstalled() {
		return stopWindowsUserTask()
	}
	return withWindowsService(func(service *mgr.Service) error {
		return stopWindowsServiceWith(service.Query, func() error {
			_, err := service.Control(svc.Stop)
			return err
		}, 60*time.Second, 250*time.Millisecond)
	})
}

func disableWindowsService() error {
	if !windowsSystemServiceInstalled() {
		return exec.Command("schtasks.exe", "/Change", "/TN", appName, "/DISABLE").Run()
	}
	return exec.Command("sc.exe", "config", appName, "start=", "disabled").Run()
}

func isWindowsProcessElevated() bool { return windows.Token(0).IsElevated() }

func windowsSystemServiceInstalled() bool {
	manager, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(appName)
	if err != nil {
		return false
	}
	_ = service.Close()
	return true
}

func windowsUserTaskInstalled() bool {
	installed, _, _, err := queryWindowsUserTask()
	return err == nil && installed
}

func windowsUserTaskInfo() (bool, bool, bool, error) {
	return queryWindowsUserTask()
}

func queryWindowsUserTask() (bool, bool, bool, error) {
	output, err := exec.Command("schtasks.exe", "/Query", "/TN", appName, "/FO", "LIST").CombinedOutput()
	if err != nil {
		lower := strings.ToLower(string(output))
		if strings.Contains(lower, "cannot find the file") || strings.Contains(lower, "does not exist") || strings.Contains(lower, "not found") {
			return false, false, false, nil
		}
		return false, false, false, fmt.Errorf("query Windows user service task %s: %w: %s", appName, err, strings.TrimSpace(string(output)))
	}
	running, enabled := parseWindowsTaskStatus(string(output))
	return true, running, enabled, nil
}

func parseWindowsTaskStatus(output string) (running, enabled bool) {
	status := ""
	for _, line := range strings.Split(string(output), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "Status") {
			status = strings.ToLower(strings.TrimSpace(value))
		}
	}
	return strings.Contains(status, "running"), status != "disabled"
}

type windowsProcessIdentity struct {
	PID  uint32
	Path string
}

func uniqueWindowsProcessIDForPath(path string, processes []windowsProcessIdentity) string {
	path = filepath.Clean(path)
	var match uint32
	for _, process := range processes {
		if process.PID == 0 || !strings.EqualFold(filepath.Clean(process.Path), path) {
			continue
		}
		if match != 0 {
			return ""
		}
		match = process.PID
	}
	if match == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(match), 10)
}

func windowsProcessIDForCurrentExecutable() string {
	path, err := currentBinaryPath()
	if err != nil {
		return ""
	}
	processes, err := windowsProcesses()
	if err != nil {
		return ""
	}
	return uniqueWindowsProcessIDForPath(path, processes)
}

func windowsProcesses() ([]windowsProcessIdentity, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("snapshot Windows processes: %w", err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil, fmt.Errorf("read Windows process snapshot: %w", err)
	}
	var processes []windowsProcessIdentity
	for {
		if process, ok := windowsProcessPath(entry.ProcessID); ok {
			processes = append(processes, process)
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return processes, nil
			}
			return nil, fmt.Errorf("advance Windows process snapshot: %w", err)
		}
	}
}

func windowsProcessPath(pid uint32) (windowsProcessIdentity, bool) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return windowsProcessIdentity{}, false
	}
	defer windows.CloseHandle(process)
	buffer := make([]uint16, 32768)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(process, 0, &buffer[0], &size); err != nil {
		return windowsProcessIdentity{}, false
	}
	return windowsProcessIdentity{PID: pid, Path: windows.UTF16ToString(buffer[:size])}, true
}

func windowsUserTaskCreateArgs(binaryPath string) []string {
	return []string{"/Create", "/SC", "ONLOGON", "/TN", appName,
		"/TR", windowsServiceBinaryPath(binaryPath), "/F"}
}

func startWindowsUserTask() error {
	installed, _, _, err := queryWindowsUserTask()
	if err != nil {
		return err
	}
	if !installed {
		return fmt.Errorf("Windows user service task %s is not installed", appName)
	}
	return exec.Command("schtasks.exe", "/Run", "/TN", appName).Run()
}

func stopWindowsUserTask() error {
	installed, _, _, err := queryWindowsUserTask()
	if err != nil {
		return err
	}
	if !installed {
		return fmt.Errorf("Windows user service task %s is not installed", appName)
	}
	return exec.Command("schtasks.exe", "/End", "/TN", appName).Run()
}

func restartWindowsUserTask() error {
	installed, _, _, err := queryWindowsUserTask()
	if err != nil {
		return err
	}
	if !installed {
		return fmt.Errorf("Windows user service task %s is not installed", appName)
	}
	if err := exec.Command("schtasks.exe", "/End", "/TN", appName).Run(); err != nil {
		return fmt.Errorf("stop Windows user service task: %w", err)
	}
	return exec.Command("schtasks.exe", "/Run", "/TN", appName).Run()
}

func withWindowsService(action func(*mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(appName)
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", appName, err)
	}
	defer service.Close()
	return action(service)
}

func restartWindowsServiceWith(query func() (svc.Status, error), stop, start func() error, timeout, interval time.Duration) error {
	if err := stopWindowsServiceWith(query, stop, timeout, interval); err != nil {
		return err
	}
	return startWindowsServiceWith(query, start, timeout, interval)
}

func startWindowsServiceWith(query func() (svc.Status, error), start func() error, timeout, interval time.Duration) error {
	status, err := query()
	if err != nil {
		return fmt.Errorf("query Windows service state: %w", err)
	}
	if status.State == svc.StopPending {
		if err := waitWindowsServiceState(query, svc.Stopped, timeout, interval); err != nil {
			return fmt.Errorf("wait for Windows service to stop before starting: %w", err)
		}
		status, err = query()
		if err != nil {
			return fmt.Errorf("query Windows service state before starting: %w", err)
		}
	}
	if status.State == svc.Running {
		return nil
	}
	if status.State != svc.StartPending {
		if err := start(); err != nil {
			return fmt.Errorf("start Windows service: %w", err)
		}
	}
	if err := waitWindowsServiceState(query, svc.Running, timeout, interval); err != nil {
		return fmt.Errorf("wait for Windows service to start: %w", err)
	}
	return nil
}

func stopWindowsServiceWith(query func() (svc.Status, error), stop func() error, timeout, interval time.Duration) error {
	status, err := query()
	if err != nil {
		return fmt.Errorf("query Windows service state: %w", err)
	}
	if status.State == svc.StartPending {
		if err := waitWindowsServiceStateIn(query, timeout, interval, svc.Running, svc.Stopped); err != nil {
			return fmt.Errorf("wait for Windows service to start before stopping: %w", err)
		}
		status, err = query()
		if err != nil {
			return fmt.Errorf("query Windows service state before stopping: %w", err)
		}
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if err := stop(); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
	}
	if err := waitWindowsServiceState(query, svc.Stopped, timeout, interval); err != nil {
		return fmt.Errorf("wait for Windows service to stop: %w", err)
	}
	return nil
}

func waitWindowsServiceState(query func() (svc.Status, error), target svc.State, timeout, interval time.Duration) error {
	return waitWindowsServiceStateIn(query, timeout, interval, target)
}

func waitWindowsServiceStateIn(query func() (svc.Status, error), timeout, interval time.Duration, targets ...svc.State) error {
	deadline := time.Now().Add(timeout)
	for {
		status, err := query()
		if err != nil {
			return err
		}
		for _, target := range targets {
			if status.State == target {
				return nil
			}
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("service did not reach any of states %v before timeout", targets)
		}
		wait := interval
		if wait > remaining {
			wait = remaining
		}
		time.Sleep(wait)
	}
}

func refreshWindowsDefinition() error {
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()

	service, err := manager.OpenService(appName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if windowsUserTaskInstalled() {
			binaryPath, err := currentBinaryPath()
			if err != nil {
				return err
			}
			if err := createWindowsUserTask(binaryPath); err != nil {
				return fmt.Errorf("refresh Windows user logon task: %w", err)
			}
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", appName, err)
	}
	defer service.Close()

	current, err := service.Config()
	if err != nil {
		return fmt.Errorf("read Windows service %s configuration: %w", appName, err)
	}
	wanted := current
	wanted.BinaryPathName = windowsServiceBinaryPath(GetBinaryPath())
	wanted.DisplayName = windowsServiceDisplayName
	wanted.StartType = mgr.StartAutomatic
	wanted.ServiceStartName = fmt.Sprintf(`NT SERVICE\%s`, appName)
	if !windowsServiceConfigNeedsUpdate(current, wanted) {
		return nil
	}
	// UpdateConfig changes the SCM's stored definition; it does not send a
	// control to or restart the currently running service process.
	if err := service.UpdateConfig(wanted); err != nil {
		return fmt.Errorf("refresh Windows service %s configuration: %w", appName, err)
	}
	return nil
}

func windowsServiceConfigNeedsUpdate(current, wanted mgr.Config) bool {
	return current.BinaryPathName != wanted.BinaryPathName ||
		current.DisplayName != wanted.DisplayName ||
		current.StartType != wanted.StartType ||
		current.ServiceStartName != wanted.ServiceStartName
}

func prepareServiceDirectories(dirs paths.Directories, binDir string) error {
	serviceAccount := fmt.Sprintf(`NT SERVICE\%s`, appName)
	directories := windowsServiceDirectories(dirs)
	seen := make(map[string]struct{}, len(directories))
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		clean := filepath.Clean(directory)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		if err := os.MkdirAll(clean, 0o750); err != nil {
			return fmt.Errorf("create service directory %q: %w", clean, err)
		}
		grant := serviceAccount + `:(OI)(CI)F`
		if output, err := exec.Command("icacls.exe", clean, "/grant", grant, "/T", "/C").CombinedOutput(); err != nil {
			return fmt.Errorf("grant service account access to %q: %w: %s", clean, err, output)
		}
	}
	if output, err := exec.Command("icacls.exe", binDir, "/grant", serviceAccount+`:(OI)(CI)RX`, "/T", "/C").CombinedOutput(); err != nil {
		return fmt.Errorf("grant service account read access to %q: %w: %s", binDir, err, output)
	}
	return nil
}

func windowsServiceDirectories(dirs paths.Directories) []string {
	return []string{
		dirs.Config, dirs.Data, dirs.Logs, dirs.Cache, dirs.SSL,
		dirs.Security, dirs.DB, dirs.Backup, filepath.Dir(dirs.PID),
	}
}
