package httputil

import (
	"net/http"
	"testing"
)

func TestAcceptsMediaType(t *testing.T) {
	tests := []struct {
		name      string
		values    []string
		mediaType string
		want      bool
	}{
		{name: "exact", values: []string{"application/json"}, mediaType: "application/json", want: true},
		{name: "case insensitive", values: []string{"Application/JSON"}, mediaType: "application/json", want: true},
		{name: "ignores parameters", values: []string{"application/json; charset=utf-8"}, mediaType: "application/json", want: true},
		{name: "separate headers", values: []string{"text/html", "application/json"}, mediaType: "application/json", want: true},
		{name: "separate ranges", values: []string{"text/html, application/json"}, mediaType: "application/json", want: true},
		{name: "quoted comma parameter", values: []string{`text/plain; note="a,b", application/json`}, mediaType: "application/json", want: true},
		{name: "jsonp is different", values: []string{"application/jsonp"}, mediaType: "application/json"},
		{name: "json sequence is different", values: []string{"application/json-seq"}, mediaType: "application/json"},
		{name: "wildcard is not explicit", values: []string{"*/*"}, mediaType: "application/json"},
		{name: "zero quality is absent", values: []string{"application/json;q=0"}, mediaType: "application/json"},
		{name: "zero quality does not hide acceptable duplicate", values: []string{"application/json;q=0, application/json;q=0.5"}, mediaType: "application/json", want: true},
		{name: "zero quality plus other type", values: []string{"application/json;q=0, text/plain"}, mediaType: "application/json"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			header := make(http.Header)
			for _, value := range test.values {
				header.Add("Accept", value)
			}
			if got := AcceptsMediaType(header, test.mediaType); got != test.want {
				t.Fatalf("AcceptsMediaType(%q, %q) = %t, want %t", test.values, test.mediaType, got, test.want)
			}
		})
	}
}

func TestAPIResponseIsTextForHTTPToolsAndTextBrowsers(t *testing.T) {
	for _, userAgent := range []string{"curl/8.5.0", "Lynx/2.9.0", "w3m/0.5.3", "Links/2.29"} {
		if !APIResponseIsText(make(http.Header), "/api/v1/items", userAgent) {
			t.Errorf("APIResponseIsText(..., %q) = false, want true", userAgent)
		}
	}
	if APIResponseIsText(make(http.Header), "/api/v1/items", "") {
		t.Fatal("missing User-Agent must keep the API JSON default")
	}
}
