// Package mode owns the resolved application mode and debug flag per AI.md PART 6.
package mode

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/apimgr/ipgaze/src/config"
)

// AppMode represents the application execution mode.
type AppMode string

const (
	// AppModeProduction is the production application mode.
	AppModeProduction AppMode = "production"
	// AppModeDevelopment is the development application mode.
	AppModeDevelopment AppMode = "development"
	// AppModeDebug is the distinct debug application mode (AI.md PART 6
	// "Six Operational States" table): entered only via `--mode debug` /
	// `MODE=debug`, never a development alias. Its own row governs the
	// Debug and Debug+Endpoints states; everything not called out there
	// falls back to development-mode behavior.
	AppModeDebug AppMode = "debug"
)

var state = struct {
	sync.RWMutex
	appMode       AppMode
	debugEnabled  bool
	debugExplicit bool
}{appMode: AppModeProduction}

// ParseMode parses a mode string and returns the corresponding AppMode.
// Accepts: "dev", "devel", "development", "prod", "production" (case-insensitive).
func ParseMode(s string) (AppMode, error) {
	normalized := strings.ToLower(strings.TrimSpace(s))
	switch normalized {
	case "dev", "devel", "development":
		return AppModeDevelopment, nil
	case "prod", "production":
		return AppModeProduction, nil
	default:
		return AppModeProduction, fmt.Errorf("invalid mode: %s (expected: dev, devel, development, prod, or production)", s)
	}
}

// ParseModeWithDebugAlias parses a mode string that may additionally be the
// special value "debug" (per AI.md PART 6 "Six Operational States"): its own
// distinct AppMode, not a development alias. Selecting it defaults the debug
// flag on (Debug+Endpoints is the default when MODE=debug and DEBUG is
// unset); an explicitly set DEBUG env var or --debug flag still wins over
// that implied default. Unlike ParseMode, this accepts "debug" successfully.
func ParseModeWithDebugAlias(s string) (m AppMode, impliedDebug bool, err error) {
	if strings.ToLower(strings.TrimSpace(s)) == "debug" {
		return AppModeDebug, true, nil
	}
	m, err = ParseMode(s)
	return m, false, err
}

// String returns the string representation of the mode.
func (m AppMode) String() string {
	return string(m)
}

// SetAppMode sets the active application mode and applies the implied debug default.
func SetAppMode(value string) {
	appMode, impliedDebug, err := ParseModeWithDebugAlias(value)
	if err != nil {
		appMode = AppModeProduction
	}
	state.Lock()
	state.appMode = appMode
	if !state.debugExplicit {
		state.debugEnabled = impliedDebug
	}
	state.Unlock()
}

// SetDebugEnabled sets the explicit debug flag from the CLI or DEBUG environment variable.
func SetDebugEnabled(enabled bool) {
	state.Lock()
	state.debugExplicit = true
	state.debugEnabled = enabled
	state.Unlock()
}

// GetCurrentAppMode returns the active application mode.
func GetCurrentAppMode() AppMode {
	state.RLock()
	defer state.RUnlock()
	return state.appMode
}

// IsAppModeDev returns true for development mode and debug mode.
func IsAppModeDev() bool {
	current := GetCurrentAppMode()
	return current == AppModeDevelopment || current == AppModeDebug
}

// IsAppModeProd returns true only in production mode.
func IsAppModeProd() bool {
	return GetCurrentAppMode() == AppModeProduction
}

// IsDebugEnabled is the only accessor for the active debug flag.
func IsDebugEnabled() bool {
	state.RLock()
	defer state.RUnlock()
	return state.debugEnabled
}

// GetAppModeString returns the active mode with its debug suffix when enabled.
func GetAppModeString() string {
	state.RLock()
	defer state.RUnlock()
	value := state.appMode.String()
	if state.debugEnabled {
		value += " [debugging]"
	}
	return value
}

// FromEnv resolves MODE and DEBUG into the active state.
func FromEnv() {
	state.Lock()
	state.appMode = AppModeProduction
	state.debugEnabled = false
	state.debugExplicit = false
	state.Unlock()
	if value := strings.TrimSpace(os.Getenv("MODE")); value != "" {
		SetAppMode(value)
	}
	if value, ok := os.LookupEnv("DEBUG"); ok && strings.TrimSpace(value) != "" {
		SetDebugEnabled(config.ParseBoolOrDefault("DEBUG", value, IsDebugEnabled()))
	}
}
