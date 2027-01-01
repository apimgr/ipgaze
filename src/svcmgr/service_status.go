package svcmgr

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

func serviceStatusQuery(args []string, inactiveMarkers ...string) ([]byte, error) {
	return serviceStatusQueryWith(func(command ...string) ([]byte, error) {
		return exec.Command(command[0], command[1:]...).CombinedOutput()
	}, args, inactiveMarkers...)
}

func serviceStatusQueryWith(run func(...string) ([]byte, error), args []string, inactiveMarkers ...string) ([]byte, error) {
	output, err := run(args...)
	if err == nil {
		return output, nil
	}
	lowerOutput := strings.ToLower(string(output))
	for _, marker := range inactiveMarkers {
		if strings.Contains(lowerOutput, strings.ToLower(marker)) {
			return output, nil
		}
	}
	return nil, fmt.Errorf("%s status query failed: %w: %s", args[0], err, strings.TrimSpace(string(output)))
}

func parseServicePID(output string) string {
	fields := strings.Fields(output)
	for index, field := range fields {
		if !strings.EqualFold(strings.Trim(field, "():;"), "pid") {
			continue
		}
		for _, candidate := range fields[index+1:] {
			candidate = strings.Trim(candidate, "():;")
			pid, err := strconv.ParseUint(candidate, 10, 32)
			if err == nil && pid > 0 {
				return strconv.FormatUint(pid, 10)
			}
		}
	}
	return ""
}
