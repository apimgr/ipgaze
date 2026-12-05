//go:build !windows

package service

import (
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestCloseDaemonStartupOutput(t *testing.T) {
	if os.Getenv("IPGAZE_DAEMON_OUTPUT_TEST") == "1" {
		_, _ = io.WriteString(os.Stdout, "banner and token\n")
		if err := CloseDaemonStartupOutput(); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestCloseDaemonStartupOutput$")
	cmd.Env = append(os.Environ(), "IPGAZE_DAEMON_OUTPUT_TEST=1", "_DAEMON_CHILD=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	output, readErr := io.ReadAll(stdout)
	waitErr := cmd.Wait()
	if readErr != nil {
		t.Fatalf("read child startup output: %v", readErr)
	}
	if waitErr != nil {
		t.Fatalf("wait for child startup output: %v", waitErr)
	}
	if got, want := string(output), "banner and token\n"; got != want {
		t.Fatalf("child startup output = %q, want %q", got, want)
	}
}

func TestWaitForDaemonStartupOutputReturnsCompleteOutput(t *testing.T) {
	reader, writer := io.Pipe()
	go func() {
		_, _ = io.WriteString(writer, "banner and token\n")
		_ = writer.Close()
	}()

	output, err := waitForDaemonStartupOutput(reader, time.Second)
	if err != nil {
		t.Fatalf("wait for daemon output: %v", err)
	}
	if got, want := string(output), "banner and token\n"; got != want {
		t.Fatalf("daemon output = %q, want %q", got, want)
	}
}

func TestWaitForDaemonStartupOutputTimesOut(t *testing.T) {
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()

	if _, err := waitForDaemonStartupOutput(reader, 10*time.Millisecond); err == nil {
		t.Fatal("wait for daemon output succeeded without EOF; want timeout")
	}
}

func TestKillDaemonProcessGroup(t *testing.T) {
	cmd := exec.Command("sh", "-c", "sleep 30 & wait")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Process.Kill()
	})

	if err := killDaemonProcessGroup(cmd.Process.Pid); err != nil {
		t.Fatalf("kill daemon process group: %v", err)
	}
	finished := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("daemon process group did not stop after SIGKILL")
	}
}
