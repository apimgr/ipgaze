package i18n

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type torTimeRequestKey struct{}
type requestTimeZoneKey struct{}

// WithTorTimeRequest marks requests that must display timestamps in UTC.
func WithTorTimeRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, torTimeRequestKey{}, true)
}

// WithRequestTimeZone resolves the server display zone once for this request.
func WithRequestTimeZone(ctx context.Context, request *http.Request) context.Context {
	zone := ServerTimeZone()
	if isTorTimeRequest(request) {
		zone = time.UTC
	}
	return context.WithValue(ctx, requestTimeZoneKey{}, zone)
}

// ServerTimeZone resolves the configured server display timezone. The server
// defaults to America/New_York and never inherits the host's implicit zone.
func ServerTimeZone() *time.Location {
	name := strings.TrimSpace(os.Getenv("TZ"))
	if name == "" {
		name = "America/New_York"
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		zone, err = time.LoadLocation("America/New_York")
		if err != nil {
			return time.UTC
		}
	}
	return zone
}

// FormatTime formats a user-facing server timestamp in the request's zone.
// Requests through the Tor hidden service always use UTC.
func FormatTime(r *http.Request, value time.Time, lang string) string {
	if r != nil {
		if zone, ok := r.Context().Value(requestTimeZoneKey{}).(*time.Location); ok && zone != nil {
			return FormatTimeInZone(value, lang, zone)
		}
	}
	if isTorTimeRequest(r) {
		return FormatTimeInZone(value, lang, time.UTC)
	}
	return FormatTimeInZone(value, lang, ServerTimeZone())
}

// FormatTimeInZone formats a timestamp using a locale's Go reference-time
// layout and an explicit timezone.
func FormatTimeInZone(value time.Time, lang string, zone *time.Location) string {
	return formatLocaleTime(value, lang, zone, "format.datetime", "January 02, 2006 at 15:04:05 MST")
}

// FormatDateInZone formats a date with the locale's date layout and an
// explicit timezone.
func FormatDateInZone(value time.Time, lang string, zone *time.Location) string {
	return formatLocaleTime(value, lang, zone, "format.date", "01/02/2006")
}

// FormatClockTimeInZone formats a clock time with the locale's time layout
// and an explicit timezone.
func FormatClockTimeInZone(value time.Time, lang string, zone *time.Location) string {
	return formatLocaleTime(value, lang, zone, "format.time", "3:04 PM")
}

// FormatClientTime formats a CLI or TUI timestamp in the user's machine zone.
func FormatClientTime(value time.Time, lang string) string {
	return FormatTimeInZone(value, lang, time.Local)
}

// FormatClientDate formats a CLI or TUI date in the user's machine zone.
func FormatClientDate(value string, lang string) string {
	parsed, err := time.ParseInLocation(time.DateOnly, value, time.Local)
	if err != nil {
		return value
	}
	return FormatDateInZone(parsed, lang, time.Local)
}

func formatLocaleTime(value time.Time, lang string, zone *time.Location, formatKey, fallback string) string {
	if zone == nil {
		zone = time.UTC
	}
	manager := getDefaultManager()
	layout := manager.T(lang, formatKey)
	if layout == formatKey || layout == "" {
		layout = fallback
	}
	formatted := value.In(zone).Format(layout)
	formatted = strings.ReplaceAll(formatted, "AM", localizedFormat(manager, lang, "format.am", "AM"))
	formatted = strings.ReplaceAll(formatted, "PM", localizedFormat(manager, lang, "format.pm", "PM"))
	if digits := manager.T(lang, "format.digits"); digits != "format.digits" && len([]rune(digits)) == 10 {
		formatted = localizeDigits(formatted, []rune(digits))
	}
	return formatted
}

func isTorTimeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if marked, _ := r.Context().Value(torTimeRequestKey{}).(bool); marked {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return strings.HasSuffix(host, ".onion")
}

func localizedFormat(manager *I18NManager, lang, key, fallback string) string {
	value := manager.T(lang, key)
	if value == key || value == "" {
		return fallback
	}
	return value
}

func localizeDigits(value string, digits []rune) string {
	var builder strings.Builder
	for _, current := range value {
		if current >= '0' && current <= '9' {
			builder.WriteRune(digits[current-'0'])
		} else {
			builder.WriteRune(current)
		}
	}
	return builder.String()
}
