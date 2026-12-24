//go:build !windows

package display

import (
	"os"
	"strings"
)

func unicodeEncodingAvailable() bool {
	for _, key := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if locale := strings.TrimSpace(os.Getenv(key)); locale != "" {
			return localeHasUTF8(locale)
		}
	}
	return false
}

func localeHasUTF8(locale string) bool {
	_, encoding, found := strings.Cut(locale, ".")
	if !found {
		return false
	}
	encoding = strings.ToLower(strings.SplitN(encoding, "@", 2)[0])
	return encoding == "utf-8" || encoding == "utf8"
}
