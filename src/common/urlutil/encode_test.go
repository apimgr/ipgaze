package urlutil

import (
	"testing"
)

func TestBuildAPIURL(t *testing.T) {
	tests := []struct {
		base        string
		path        string
		pathParams  map[string]string
		queryParams map[string]string
		want        string
	}{
		{"https://ifcfg.us", "/api/v1/server/healthz", nil, nil, "https://ifcfg.us/api/v1/server/healthz"},
		{"https://ifcfg.us/base/", "/api/v1/items/{id}", map[string]string{"id": "a/b c"}, map[string]string{"q": "a&b", "lang": "en"}, "https://ifcfg.us/base/api/v1/items/a%2Fb%20c?lang=en&q=a%26b"},
		{"http://localhost:8080", "/api/v1/ip", nil, nil, "http://localhost:8080/api/v1/ip"},
	}
	for _, tt := range tests {
		got := BuildAPIURL(tt.base, tt.path, tt.pathParams, tt.queryParams)
		if got != tt.want {
			t.Errorf("BuildAPIURL(%q, %q, ...) = %q, want %q", tt.base, tt.path, got, tt.want)
		}
	}
}

func TestBuildAPIURLRejectsInvalidBase(t *testing.T) {
	if got := BuildAPIURL("/relative", "/api/v1/items", nil, nil); got != "" {
		t.Errorf("BuildAPIURL(relative base) = %q, want empty", got)
	}
}

func TestEncodePathSegment(t *testing.T) {
	got := EncodePathSegment("hello world/path")
	if got != "hello%20world%2Fpath" {
		t.Errorf("unexpected: %q", got)
	}
}

func TestBuildQueryString(t *testing.T) {
	got := BuildQueryString(map[string]string{"a": "1", "b": "2"})
	if got != "a=1&b=2" {
		t.Errorf("BuildQueryString() = %q, want %q", got, "a=1&b=2")
	}
}

func TestBuildQueryString_Empty(t *testing.T) {
	if got := BuildQueryString(map[string]string{}); got != "" {
		t.Errorf("BuildQueryString(empty) = %q, want empty string", got)
	}
}

func TestEncodeQueryValue(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"hello world", "hello+world"},
		{"a&b=c", "a%26b%3Dc"},
		{"", ""},
		{"plain", "plain"},
	}
	for _, tt := range tests {
		if got := EncodeQueryValue(tt.in); got != tt.want {
			t.Errorf("EncodeQueryValue(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
