//go:build !windows

package service

import (
	"io"
	"os"
	"os/exec"
	"testing"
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
