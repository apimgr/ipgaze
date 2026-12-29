package svcmgr

import (
	"errors"
	"fmt"
	"os"
)

func removeServiceData(directories []string, pid string, removeAll func(string) error, remove func(string) error) error {
	for _, path := range directories {
		if path == "" {
			continue
		}
		if err := removeAll(path); err != nil {
			return fmt.Errorf("remove service data %s: %w", path, err)
		}
	}
	if pid == "" {
		return nil
	}
	if err := remove(pid); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove service PID file %s: %w", pid, err)
	}
	return nil
}
