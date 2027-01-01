package ssl

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadRFC2136TSIGFileBINDAndCertbot(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, filename, contents string
		want                     map[string]string
	}{
		{
			name:     "BIND key",
			filename: "bind.key",
			contents: `key "acme.example." { algorithm hmac-sha512.; secret "bind-secret"; };`,
			want: map[string]string{
				"DNSUPDATE_TSIG_KEY": "acme.example.", "DNSUPDATE_TSIG_SECRET": "bind-secret",
				"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512.",
			},
		},
		{
			name:     "certbot key",
			filename: "certbot.conf",
			contents: "# generated\ndns_rfc2136_server = ns.example.test\ndns_rfc2136_port = 5353\ndns_rfc2136_name = acme\ndns_rfc2136_secret = certbot-secret\ndns_rfc2136_algorithm = HMAC-SHA256\ndns_rfc2136_sign_query = True\nignored = value\n",
			want: map[string]string{
				"DNSUPDATE_TSIG_KEY": "acme", "DNSUPDATE_TSIG_SECRET": "certbot-secret",
				"DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256.", "DNSUPDATE_NAMESERVER": "ns.example.test:5353",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(sslDir, tt.filename)
			if err := os.WriteFile(path, []byte(tt.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := ReadRFC2136TSIGFile(dir, tt.filename)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("imported values = %#v, want %#v", got, tt.want)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(contents) != tt.contents {
				t.Fatal("key file was modified")
			}
		})
	}
}

func TestReadRFC2136TSIGFileRejectsSymlinksAndUnsupportedCertbotDefault(t *testing.T) {
	dir := t.TempDir()
	sslDir := filepath.Join(dir, "ssl")
	if err := os.Mkdir(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(sslDir, "valid.conf")
	contents := "dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = acme\ndns_rfc2136_secret = secret\ndns_rfc2136_algorithm = HMAC-SHA256\n"
	if err := os.WriteFile(valid, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sslDir, "link.conf")
	if err := os.Symlink(valid, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ReadRFC2136TSIGFile(dir, "link.conf"); err == nil {
		t.Fatal("symlinked key file was accepted")
	}
	outside := filepath.Join(dir, "outside.conf")
	if err := os.WriteFile(outside, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRFC2136TSIGFile(dir, "../outside.conf"); err == nil {
		t.Fatal("relative path traversal was accepted")
	}
	directoryLink := filepath.Join(sslDir, "outside-dir")
	if err := os.Symlink(dir, directoryLink); err == nil {
		if _, err := ReadRFC2136TSIGFile(dir, filepath.Join("outside-dir", "outside.conf")); err == nil {
			t.Fatal("relative path through an escaping directory symlink was accepted")
		}
	}
	if _, err := ReadRFC2136TSIGFile(dir, "missing.conf"); err == nil {
		t.Fatal("unlisted key path unexpectedly resolved")
	}
	if err := os.WriteFile(valid, []byte("dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = acme\ndns_rfc2136_secret = secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRFC2136TSIGFile(dir, "valid.conf"); err == nil {
		t.Fatal("certbot file without an algorithm was accepted")
	}
}

func TestReadRFC2136TSIGFileAcceptsAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dns.conf")
	contents := "dns_rfc2136_server = ns.example.test\ndns_rfc2136_name = acme\ndns_rfc2136_secret = secret\ndns_rfc2136_algorithm = HMAC-SHA256\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRFC2136TSIGFile(dir, path)
	if err != nil {
		t.Fatalf("read absolute TSIG path: %v", err)
	}
	if got["DNSUPDATE_NAMESERVER"] != "ns.example.test:53" || got["DNSUPDATE_TSIG_SECRET"] != "secret" {
		t.Fatalf("imported absolute-path values = %#v", got)
	}
}
