package httputil

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
)

// AcceptsMediaType reports whether Accept contains an acceptable exact media type.
func AcceptsMediaType(header http.Header, mediaType string) bool {
	expected, _, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false
	}
	for _, value := range header.Values("Accept") {
		for _, item := range splitMediaRanges(value) {
			actual, parameters, parseErr := mime.ParseMediaType(strings.TrimSpace(item))
			if parseErr != nil || !strings.EqualFold(actual, expected) {
				continue
			}
			if quality, present := parameters["q"]; present {
				score, parseErr := strconv.ParseFloat(quality, 64)
				if parseErr != nil || score <= 0 || score > 1 {
					continue
				}
			}
			return true
		}
	}
	return false
}

// FrontendResponseType returns the negotiated format for a frontend route.
func FrontendResponseType(header http.Header, userAgent string) string {
	switch {
	case AcceptsMediaType(header, "application/json"):
		return "json"
	case AcceptsMediaType(header, "text/html"):
		return "html"
	case AcceptsMediaType(header, "text/plain"):
		return "text"
	case IsOurCliClient(userAgent):
		return "json"
	case IsTextBrowser(userAgent):
		return "html"
	case IsHttpTool(userAgent):
		return "text"
	default:
		return "html"
	}
}

// APIResponseIsText reports whether an API route should return plain text.
func APIResponseIsText(header http.Header, path, userAgent string) bool {
	if strings.HasSuffix(path, ".txt") {
		return true
	}
	if AcceptsMediaType(header, "application/json") {
		return false
	}
	if AcceptsMediaType(header, "text/plain") {
		return true
	}
	return IsNonInteractiveClient(userAgent) || IsTextBrowser(userAgent)
}

func splitMediaRanges(value string) []string {
	var ranges []string
	start := 0
	quoted := false
	escaped := false
	for index, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted && char == '\\' {
			escaped = true
			continue
		}
		if char == '"' {
			quoted = !quoted
			continue
		}
		if char == ',' && !quoted {
			ranges = append(ranges, value[start:index])
			start = index + 1
		}
	}
	return append(ranges, value[start:])
}
