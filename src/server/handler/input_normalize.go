package handler

import "strings"

func normalizeTextInput(value string) string {
	return strings.TrimSpace(value)
}

func validatePasswordInput(value string) (string, bool) {
	if value != normalizeTextInput(value) {
		return "", false
	}
	return value, true
}
