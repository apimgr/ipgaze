//go:build linux

package gui

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const linuxThemeRefreshInterval = 2 * time.Second
const linuxThemeCommandTimeout = 500 * time.Millisecond

type linuxThemeDetector struct {
	mu        sync.Mutex
	checkedAt time.Time
	dark      bool
	run       func(context.Context) ([]byte, error)
}

func newLinuxThemeDetector() *linuxThemeDetector {
	return &linuxThemeDetector{run: func(ctx context.Context) ([]byte, error) {
		return exec.CommandContext(ctx, "gsettings", "get", "org.gnome.desktop.interface", "color-scheme").Output()
	}}
}

func (d *linuxThemeDetector) darkMode() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.checkedAt.IsZero() && time.Since(d.checkedAt) < linuxThemeRefreshInterval {
		return d.dark
	}
	d.checkedAt = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), linuxThemeCommandTimeout)
	defer cancel()
	output, err := d.run(ctx)
	if err == nil {
		dark, valid := parseLinuxTheme(output)
		if valid {
			d.dark = dark
		}
	}
	return d.dark
}

func parseLinuxTheme(output []byte) (bool, bool) {
	value := strings.Trim(strings.TrimSpace(string(output)), "'\"")
	switch value {
	case "prefer-dark":
		return true, true
	case "prefer-light", "default":
		return false, true
	default:
		return false, false
	}
}
