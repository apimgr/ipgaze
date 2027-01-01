//go:build linux

package gui

import (
	"context"
	"errors"
	"testing"
)

func TestLinuxThemeDetector(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
		err   error
		want  bool
	}{
		{name: "dark", value: []byte("'prefer-dark'\n"), want: true},
		{name: "light", value: []byte("'prefer-light'\n"), want: false},
		{name: "default", value: []byte("'default'\n"), want: false},
		{name: "probe failure", err: errors.New("gsettings unavailable"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector := &linuxThemeDetector{run: func(context.Context) ([]byte, error) {
				return tt.value, tt.err
			}}
			if got := detector.darkMode(); got != tt.want {
				t.Fatalf("darkMode() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestParseLinuxThemeRejectsUnknownValue(t *testing.T) {
	if dark, valid := parseLinuxTheme([]byte("'custom-theme'\n")); dark || valid {
		t.Fatalf("parseLinuxTheme() = (%t, %t), want (false, false)", dark, valid)
	}
}
