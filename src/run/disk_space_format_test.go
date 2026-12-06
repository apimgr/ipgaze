package run

import "testing"

func TestFormatHumanBytes(t *testing.T) {
	tests := []struct {
		bytes uint64
		want  string
	}{
		{bytes: 0, want: "0 B"},
		{bytes: 1023, want: "1023 B"},
		{bytes: 1024, want: "1.0 KiB"},
		{bytes: 1572864, want: "1.5 MiB"},
		{bytes: 1073741824, want: "1.0 GiB"},
	}
	for _, test := range tests {
		if got := formatHumanBytes(test.bytes); got != test.want {
			t.Errorf("formatHumanBytes(%d) = %q, want %q", test.bytes, got, test.want)
		}
	}
}
