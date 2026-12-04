// Package format renders shared human-readable values.
package format

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/ipgaze/src/common/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

// Count renders an integer using locale-specific grouping and digits.
func Count(value int64, locale string) string {
	return message.NewPrinter(formatLanguage(locale)).Sprintf("%d", value)
}

// Size renders bytes through terabytes using 1024-byte boundaries.
func Size(value uint64, locale string) string {
	if value < 1024 {
		return i18n.TranslatePluralValue(locale, "plurals.size.bytes", int(value), Count(int64(value), locale))
	}

	amount := float64(value)
	units := []string{"kilobytes", "megabytes", "gigabytes", "terabytes"}
	unit := units[0]
	for index := range units {
		amount /= 1024
		unit = units[index]
		if amount < 1024 || index == len(units)-1 {
			break
		}
	}

	printer := message.NewPrinter(formatLanguage(locale))
	rounded := math.Round(amount*10) / 10
	precision := 1
	if math.Mod(rounded, 1) == 0 {
		precision = 0
	}
	count := printer.Sprintf("%."+strconv.Itoa(precision)+"f", rounded)
	pluralCount := -1
	if rounded == 1 {
		pluralCount = 1
	}
	return i18n.TranslatePluralValue(locale, "plurals.size."+unit, pluralCount, count)
}

func formatLanguage(locale string) language.Tag {
	if strings.TrimSpace(locale) == "" {
		locale = "en"
	}
	return language.Make(locale)
}

// Duration renders the largest fitting duration units with at most two units.
func Duration(value time.Duration, locale string) string {
	seconds := int(value / time.Second)
	if seconds < 0 {
		seconds = 0
	}
	if seconds < 60 {
		return durationUnit(locale, "seconds", seconds)
	}

	minutes := seconds / 60
	if minutes < 60 {
		parts := []string{durationUnit(locale, "minutes", minutes)}
		if remainder := seconds % 60; remainder > 0 {
			parts = append(parts, durationUnit(locale, "seconds", remainder))
		}
		return strings.Join(parts, " ")
	}

	hours := minutes / 60
	if hours < 24 {
		parts := []string{durationUnit(locale, "hours", hours)}
		if remainder := minutes % 60; remainder > 0 {
			parts = append(parts, durationUnit(locale, "minutes", remainder))
		}
		return strings.Join(parts, " ")
	}

	days := hours / 24
	parts := []string{durationUnit(locale, "days", days)}
	if remainder := hours % 24; remainder > 0 {
		parts = append(parts, durationUnit(locale, "hours", remainder))
	}
	return strings.Join(parts, " ")
}

func durationUnit(locale, unit string, count int) string {
	return i18n.TranslatePlural(locale, "plurals.duration."+unit, count)
}
