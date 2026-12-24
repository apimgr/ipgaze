//go:build !windows

package display

import "testing"

func TestLocaleHasUTF8(t *testing.T) {
	cases := []struct {
		locale string
		want   bool
	}{
		{"en_US.UTF-8", true},
		{"C.UTF8", true},
		{"en_US.utf-8@euro", true},
		{"en_US.ISO-8859-1", false},
		{"C", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := localeHasUTF8(tc.locale); got != tc.want {
			t.Errorf("localeHasUTF8(%q) = %t, want %t", tc.locale, got, tc.want)
		}
	}
}
