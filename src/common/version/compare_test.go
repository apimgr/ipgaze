package version

import (
	"strings"
	"testing"
)

func TestFormatOf(t *testing.T) {
	tests := []struct {
		value string
		want  string
		valid bool
	}{
		{value: "1.2.3", want: "stable", valid: true},
		{value: "1.2.3-rc.1+build.7", want: "stable", valid: true},
		{value: "20251205143022-beta", want: "beta", valid: true},
		{value: "a1b2c3d", want: "devel", valid: true},
		{value: "v1.2.3"},
		{value: "1.02.3"},
		{value: "20251305143022-beta"},
		{value: "devel"},
		{value: strings.Repeat("a", 40)},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, valid := FormatOf(test.value)
			if got != test.want || valid != test.valid {
				t.Errorf("FormatOf(%q) = (%q, %t), want (%q, %t)", test.value, got, valid, test.want, test.valid)
			}
		})
	}
}

func TestIsOlder(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want bool
	}{
		{name: "stable numeric", from: "1.9.0", to: "1.10.0", want: true},
		{name: "prerelease before release", from: "1.2.3-rc.1", to: "1.2.3", want: true},
		{name: "numeric prerelease identifiers", from: "1.2.3-alpha.2", to: "1.2.3-alpha.10", want: true},
		{name: "release after prerelease", from: "1.2.3", to: "1.2.3-rc.1"},
		{name: "build metadata ignored", from: "1.2.3+build.1", to: "1.2.3+build.2"},
		{name: "beta timestamp", from: "20251205143022-beta", to: "20251206143022-beta", want: true},
		{name: "devel differs", from: "a1b2c3d", to: "d4e5f6a", want: true},
		{name: "devel differs in reverse", from: "d4e5f6a", to: "a1b2c3d", want: true},
		{name: "different formats", from: "1.2.3", to: "20251206143022-beta", want: true},
		{name: "equal", from: "1.2.3", to: "1.2.3"},
		{name: "equal local dev label", from: "devel", to: "devel"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsOlder(test.from, test.to); got != test.want {
				t.Errorf("IsOlder(%q, %q) = %t, want %t", test.from, test.to, got, test.want)
			}
		})
	}
}
