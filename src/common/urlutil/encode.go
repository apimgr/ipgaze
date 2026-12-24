// Package urlutil provides URL construction and encoding helpers.
package urlutil

import (
	"net/url"
	"strings"
)

// BuildAPIURL constructs an API URL with encoded path and query parameters.
func BuildAPIURL(baseURL, path string, pathParams, queryParams map[string]string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}

	encodedPath := path
	for key, value := range pathParams {
		encodedPath = strings.ReplaceAll(encodedPath, "{"+key+"}", url.PathEscape(value))
	}
	rawPath := strings.TrimSuffix(u.EscapedPath(), "/") + encodedPath
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return ""
	}
	u.Path = decodedPath
	u.RawPath = rawPath
	if len(queryParams) > 0 {
		query := u.Query()
		for key, value := range queryParams {
			query.Set(key, value)
		}
		u.RawQuery = query.Encode()
	}
	return u.String()
}

// EncodePathSegment URL-encodes a single path segment (encodes slashes too).
func EncodePathSegment(s string) string {
	return url.PathEscape(s)
}

// EncodeQueryValue URL-encodes a query parameter value.
func EncodeQueryValue(s string) string {
	return url.QueryEscape(s)
}

// BuildQueryString returns deterministically encoded query values from a map.
func BuildQueryString(params map[string]string) string {
	vals := url.Values{}
	for k, v := range params {
		vals.Set(k, v)
	}
	return vals.Encode()
}
