package domainutil

import (
	"reflect"
	"testing"
)

func TestNormalizeDomainEntry(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "scheme path port and case", input: " HTTPS://MyApp.com:8443/path?q=1#fragment ", want: "myapp.com"},
		{name: "bare host port", input: "MyApp.com:8080", want: "myapp.com"},
		{name: "trailing dot", input: "MyApp.com.", want: "myapp.com"},
		{name: "unsupported scheme", input: "ftp://example.com", want: ""},
		{name: "userinfo", input: "https://user@example.com", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := NormalizeDomainEntry(test.input); got != test.want {
				t.Fatalf("NormalizeDomainEntry(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestNormalizeDomainEntriesDeduplicates(t *testing.T) {
	got := NormalizeDomainEntries("https://MyApp.com/path, myapp.com., ftp://bad.example, api.example.com:443, https://192.0.2.1:8443, [2001:db8::1]")
	want := []string{"myapp.com", "api.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeDomainEntries() = %v, want %v", got, want)
	}
}
