package i18n_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
)

func TestFormatTimeInZoneUsesLocaleLayout(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	value := time.Date(2024, time.December, 31, 23, 0, 0, 0, time.UTC)
	if got, want := i18n.FormatTimeInZone(value, "en", zone), "December 31, 2024 at 18:00:00 EST"; got != want {
		t.Errorf("English timestamp = %q, want %q", got, want)
	}
	if got, want := i18n.FormatTimeInZone(value, "de", zone), "31.12.2024 18:00:00 EST"; got != want {
		t.Errorf("German timestamp = %q, want %q", got, want)
	}
	if got, want := i18n.FormatDateInZone(value, "de", zone), "31.12.2024"; got != want {
		t.Errorf("German date = %q, want %q", got, want)
	}
	if got, want := i18n.FormatClockTimeInZone(value, "de", zone), "18:00"; got != want {
		t.Errorf("German time = %q, want %q", got, want)
	}
}

func TestFormatTimeUsesServerZoneAndTorUTC(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	value := time.Date(2024, time.December, 31, 23, 0, 0, 0, time.UTC)
	request := httptest.NewRequest("GET", "http://example.test/", nil)
	if got, want := i18n.FormatTime(request, value, "en"), "December 31, 2024 at 18:00:00 EST"; got != want {
		t.Errorf("server timestamp = %q, want %q", got, want)
	}
	torRequest := request.WithContext(i18n.WithTorTimeRequest(context.Background()))
	if got, want := i18n.FormatTime(torRequest, value, "en"), "December 31, 2024 at 23:00:00 UTC"; got != want {
		t.Errorf("Tor timestamp = %q, want %q", got, want)
	}
	onionRequest := httptest.NewRequest("GET", "http://service.onion/", nil)
	if got, want := i18n.FormatTime(onionRequest, value, "en"), "December 31, 2024 at 23:00:00 UTC"; got != want {
		t.Errorf("onion timestamp = %q, want %q", got, want)
	}
}

func TestFormatTimeUsesZoneResolvedOnceForRequest(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	request := httptest.NewRequest("GET", "http://example.test/", nil)
	request = request.WithContext(i18n.WithRequestTimeZone(request.Context(), request))
	t.Setenv("TZ", "UTC")
	value := time.Date(2024, time.December, 31, 23, 0, 0, 0, time.UTC)
	if got, want := i18n.FormatTime(request, value, "en"), "December 31, 2024 at 18:00:00 EST"; got != want {
		t.Errorf("request timestamp = %q, want zone resolved before formatting %q", got, want)
	}
}

func TestFormatTimeLocalizesArabicDigitsAndDayPeriod(t *testing.T) {
	zone := time.UTC
	value := time.Date(2024, time.January, 2, 15, 4, 5, 0, zone)
	got := i18n.FormatTimeInZone(value, "ar", zone)
	if !strings.Contains(got, "٢") || !strings.Contains(got, "٣") || !strings.Contains(got, "م") || strings.Contains(got, "PM") || strings.ContainsAny(got, "0123456789") {
		t.Errorf("Arabic timestamp is not localized: %q", got)
	}
}
