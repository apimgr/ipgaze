package format

import (
	"testing"
	"time"
)

func TestDurationUsesLargestUnitsAndLocalePluralRules(t *testing.T) {
	tests := []struct {
		name   string
		value  time.Duration
		locale string
		want   string
	}{
		{name: "zero", value: 0, locale: "en", want: "0 seconds"},
		{name: "seconds", value: 45 * time.Second, locale: "en", want: "45 seconds"},
		{name: "minute and seconds", value: 65 * time.Second, locale: "en", want: "1 minute 5 seconds"},
		{name: "hours and minutes", value: 90 * time.Minute, locale: "en", want: "1 hour 30 minutes"},
		{name: "days and hours", value: (3*24 + 4) * time.Hour, locale: "en", want: "3 days 4 hours"},
		{name: "Spanish", value: 2*time.Hour + 5*time.Minute, locale: "es", want: "2 horas 5 minutos"},
		{name: "Arabic dual", value: 2 * time.Hour, locale: "ar", want: "ساعتان"},
		{name: "Japanese", value: 3 * 24 * time.Hour, locale: "ja", want: "3 日"},
		{name: "negative", value: -time.Second, locale: "en", want: "0 seconds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := Duration(test.value, test.locale); got != test.want {
				t.Errorf("Duration(%s, %q) = %q, want %q", test.value, test.locale, got, test.want)
			}
		})
	}
}

func TestCountAndSizeUseSharedLocalizedFormats(t *testing.T) {
	if got := Count(1234567, "en"); got != "1,234,567" {
		t.Errorf("Count(1234567, en) = %q, want %q", got, "1,234,567")
	}
	if got := Count(1234567, "de"); got != "1.234.567" {
		t.Errorf("Count(1234567, de) = %q, want %q", got, "1.234.567")
	}
	for value, want := range map[uint64]string{
		0:                     "0 bytes",
		1:                     "1 byte",
		512:                   "512 bytes",
		1024:                  "1 kilobyte",
		1536:                  "1.5 kilobytes",
		1 << 20:               "1 megabyte",
		1 << 30:               "1 gigabyte",
		1 << 40:               "1 terabyte",
		1025:                  "1 kilobyte",
		(1 << 40) + (1 << 39): "1.5 terabytes",
	} {
		if got := Size(value, "en"); got != want {
			t.Errorf("Size(%d, en) = %q, want %q", value, got, want)
		}
	}
}
