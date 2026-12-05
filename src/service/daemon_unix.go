//go:build !windows

package service

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	applog "github.com/apimgr/ipgaze/src/log"
)

// Daemonize forks the process and detaches from the controlling terminal.
//
// Behaviour:
//   - If already reparented to init (PPID == 1) → no-op, returns nil.
//   - If _DAEMON_CHILD env var is set → we are the re-exec'd child, returns nil
//     so normal startup continues.
//   - Otherwise → re-exec self with _DAEMON_CHILD=1 and Setsid=true, print the
//     child PID using the caller's language, then exit 0 from the parent.
//
// Call only when daemonization has been requested (--daemon flag or config).
func Daemonize(lang string) error {
	// Already reparented to init — we are already a daemon.
	if os.Getppid() == 1 {
		return nil
	}

	// We are the re-exec'd daemon child — continue normal startup.
	if os.Getenv("_DAEMON_CHILD") != "" {
		return nil
	}

	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("getting executable path: %w", err)
	}

	args := filterDaemonFlag(os.Args[1:])
	cmd := exec.Command(execPath, args...)
	cmd.Env = append(os.Environ(), "_DAEMON_CHILD=1")
	cmd.Stdin = nil
	startupOutput, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create daemon startup output pipe: %w", err)
	}
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		// Create a new session to detach from the controlling terminal.
		Setsid: true,
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting daemon: %w", err)
	}
	output, err := waitForDaemonStartupOutput(startupOutput, 60*time.Second)
	if err != nil {
		groupErr := killDaemonProcessGroup(cmd.Process.Pid)
		if groupErr != nil {
			_ = cmd.Process.Kill()
		}
		_ = startupOutput.Close()
		_ = cmd.Wait()
		if groupErr != nil {
			return fmt.Errorf("daemon startup timed out and its process group could not be terminated: %w", groupErr)
		}
		return fmt.Errorf("daemon startup did not produce output before timeout: %w", err)
	}
	_ = cmd.Process.Release()
	if len(output) > 0 {
		applog.ConsoleMu.Lock()
		_, writeErr := os.Stdout.Write(output)
		applog.ConsoleMu.Unlock()
		if writeErr != nil {
			return fmt.Errorf("write daemon startup output: %w", writeErr)
		}
	}

	mgr := i18n.NewTranslationManager()
	fmt.Printf("%s\n", mgr.Tf(lang, "daemon_started", strconv.Itoa(cmd.Process.Pid)))
	os.Exit(0)
	return nil
}

func killDaemonProcessGroup(pid int) error {
	if pid <= 1 {
		return fmt.Errorf("invalid daemon process group ID %d", pid)
	}
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}

func waitForDaemonStartupOutput(output io.Reader, timeout time.Duration) ([]byte, error) {
	type result struct {
		output []byte
		err    error
	}
	completed := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(output)
		completed <- result{output: data, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-completed:
		if result.err != nil {
			return nil, fmt.Errorf("read daemon startup output: %w", result.err)
		}
		return result.output, nil
	case <-timer.C:
		return nil, fmt.Errorf("timed out after %s", timeout)
	}
}

// CloseDaemonStartupOutput lets the parent forward the complete banner write.
func CloseDaemonStartupOutput() error {
	if os.Getenv("_DAEMON_CHILD") == "" {
		return nil
	}
	return os.Stdout.Close()
}
