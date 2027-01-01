package svcmgr

import (
	"strconv"
	"strings"
)

func launchdProcessStatus(output string) (string, string) {
	state := "stopped"
	pid := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `"PID"`) {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		value := strings.Trim(strings.TrimSpace(parts[1]), ";\" ")
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil || parsed == 0 {
			return state, ""
		}
		return "running", value
	}
	return state, pid
}

func shouldUnloadLaunchd(status SystemServiceStatusInfo) bool {
	return status.Loaded
}

func launchdServiceEnabled(output, label string) bool {
	needle := `"` + label + `"`
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, needle) {
			continue
		}
		parts := strings.SplitN(line, "=>", 2)
		if len(parts) != 2 {
			continue
		}
		value := strings.ToLower(strings.Trim(strings.TrimSpace(parts[1]), ";"))
		if value == "true" || value == "disabled" {
			return false
		}
		if value == "false" || value == "enabled" {
			return true
		}
	}
	return true
}

func restartLaunchd(stop, start func() error) error {
	if err := stop(); err != nil {
		return err
	}
	return start()
}
