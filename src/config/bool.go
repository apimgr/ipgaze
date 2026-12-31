package config

import (
	"log/slog"
	"sync"

	"github.com/apimgr/ipgaze/src/common/boolutil"
)

var warnedInvalidConfigBooleans sync.Map

// ParseBool parses a string into a boolean using truthy/falsy values.
// Returns the parsed value and nil on success.
// Returns false and an error for invalid values.
// Empty string returns the provided default value.
func ParseBool(s string, defaultVal bool) (bool, error) {
	return boolutil.Parse(s, defaultVal)
}

// ParseBoolOrDefault handles configuration booleans without stopping startup.
// Invalid values use the supplied default and emit a warning for that value.
func ParseBoolOrDefault(name, s string, defaultVal bool) bool {
	return parseBoolOrDefault(name, name, s, defaultVal)
}

func parseBoolOrDefault(warningKey, name, s string, defaultVal bool) bool {
	val, err := ParseBool(s, defaultVal)
	if err != nil {
		if _, loaded := warnedInvalidConfigBooleans.LoadOrStore(warningKey, struct{}{}); !loaded {
			slog.Warn("invalid boolean; using default", "setting", name, "value", s, "default", defaultVal)
		}
		return defaultVal
	}
	return val
}

// IsTruthy checks if a string represents a truthy value.
// Returns false for empty strings (unlike ParseBool which uses default).
func IsTruthy(s string) bool {
	return boolutil.IsTruthy(s)
}

// IsFalsy checks if a string represents a falsy value.
// Returns false for empty strings (unlike ParseBool which uses default).
func IsFalsy(s string) bool {
	return boolutil.IsFalsy(s)
}
