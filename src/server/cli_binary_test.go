package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanCLIBinariesRequiresMatchingReleaseMetadata(t *testing.T) {
	dir := t.TempDir()
	filename := "ipgaze-cli-linux-amd64"
	binary := []byte("release binary")
	if err := os.WriteFile(filepath.Join(dir, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(checksum+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := scanCLIBinaries(dir)
	entry, ok := got["linux-amd64"]
	if !ok || entry.Version != "1.2.3" || entry.SHA256 != checksum {
		t.Fatalf("scanCLIBinaries() = %#v, want verified linux-amd64 release", got)
	}

	if err := os.WriteFile(filepath.Join(dir, filename), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := scanCLIBinaries(dir); len(got) != 0 {
		t.Fatalf("scanCLIBinaries() published mismatched binary: %#v", got)
	}
}

func writeTestCLIBinary(t *testing.T, dir, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	filename := "ipgaze-cli-linux-amd64"
	binary := []byte("release binary")
	if err := os.WriteFile(filepath.Join(dir, filename), binary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte(version+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)
	checksum := hex.EncodeToString(digest[:])
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(checksum+"  "+filename+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestValidatedCLIMinVersion(t *testing.T) {
	tests := []struct {
		name    string
		minimum string
		version string
		want    string
	}{
		{name: "stable", minimum: "2.0.0", version: "1.2.3", want: "2.0.0"},
		{name: "beta", minimum: "20251205143022-beta", version: "20251206143022-beta", want: "20251205143022-beta"},
		{name: "devel", minimum: "a1b2c3d", version: "d4e5f6a", want: "a1b2c3d"},
		{name: "format mismatch", minimum: "20251205143022-beta", version: "1.2.3"},
		{name: "malformed minimum", minimum: "1.02.3", version: "1.2.3"},
		{name: "malformed artifact", minimum: "1.2.3", version: "v1.2.3"},
		{name: "no published artifacts", minimum: "1.2.3"},
		{name: "empty minimum", version: "1.2.3"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			versions := map[string]cliVersionEntry{}
			if test.version != "" {
				versions["linux-amd64"] = cliVersionEntry{Version: test.version}
			}
			if got := validatedCLIMinVersion(test.minimum, versions); got != test.want {
				t.Errorf("validatedCLIMinVersion() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestValidatedCLIMinVersionWarnsOnce(t *testing.T) {
	previous := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(previous)

	for range 2 {
		validatedCLIMinVersion("not-a-version!", map[string]cliVersionEntry{"linux-amd64": {Version: "1.2.3"}})
	}
	if count := strings.Count(output.String(), "server.update.cli_min_version ignored"); count != 1 {
		t.Errorf("warning count = %d, want 1; output: %s", count, output.String())
	}
}
