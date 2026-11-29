package theme

import (
	"math"
	"strconv"
	"strings"
)

// ReadableTextOn returns "#000000" or "#ffffff", whichever gives the higher
// WCAG contrast ratio against bg, so button/badge text stays >= 4.5:1
// readable regardless of how a palette's accent color is tuned. Exported for
// reuse by non-CSS consumers (e.g. src/graphql's inline-styled explorer)
// that render solid-color buttons against palette accent colors.
func ReadableTextOn(bg string) string {
	r, g, bl, ok := hexToRGB(bg)
	if !ok {
		return "#ffffff"
	}
	lum := relativeLuminance(r, g, bl)
	contrastBlack := (lum + 0.05) / 0.05
	contrastWhite := 1.05 / (lum + 0.05)
	if contrastBlack >= contrastWhite {
		return "#000000"
	}
	return "#ffffff"
}

// hexToRGB parses a "#rrggbb" string into 0-255 channel values.
func hexToRGB(hex string) (r, g, b int, ok bool) {
	h := strings.TrimPrefix(hex, "#")
	if len(h) != 6 {
		return 0, 0, 0, false
	}
	rv, err1 := strconv.ParseInt(h[0:2], 16, 32)
	gv, err2 := strconv.ParseInt(h[2:4], 16, 32)
	bv, err3 := strconv.ParseInt(h[4:6], 16, 32)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return int(rv), int(gv), int(bv), true
}

// relativeLuminance implements the WCAG 2.1 relative luminance formula.
func relativeLuminance(r, g, b int) float64 {
	toLinear := func(c int) float64 {
		cs := float64(c) / 255
		if cs <= 0.03928 {
			return cs / 12.92
		}
		return math.Pow((cs+0.055)/1.055, 2.4)
	}
	return 0.2126*toLinear(r) + 0.7152*toLinear(g) + 0.0722*toLinear(b)
}
