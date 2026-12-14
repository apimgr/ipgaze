package db

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/paths"
)

func TestBuildSQLServerURLUsesDatabaseQuery(t *testing.T) {
	got, err := buildDatabaseURL("sqlserver", "db.example.test", "1433", "ipgaze", "app", "secret", "require", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse generated SQL Server URL: %v", err)
	}
	if parsed.Path != "" {
		t.Errorf("SQL Server URL path = %q, want empty instance path", parsed.Path)
	}
	if got := parsed.Query().Get("database"); got != "ipgaze" {
		t.Errorf("database query = %q, want ipgaze", got)
	}
}

func TestBuildSQLServerURLAllowsClientTLSFiles(t *testing.T) {
	got, err := buildDatabaseURL("sqlserver", "db.example.test", "1433", "ipgaze", "app", "secret", "require", "", "client.crt", "client.key")
	if err != nil {
		t.Fatal("build SQL Server URL with client TLS files:", err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatalf("parse generated SQL Server URL: %v", err)
	}
	if parsed.Query().Get("encrypt") != "true" || parsed.Query().Get("trustservercertificate") != "true" {
		t.Fatalf("client TLS URL has unexpected TLS mode: %q", parsed.RawQuery)
	}
	if _, err := buildDatabaseURL("sqlserver", "db.example.test", "1433", "ipgaze", "app", "secret", "require", "", "../../client.crt", "client.key"); err == nil {
		t.Fatal("SQL Server client certificate path escaped the config ssl directory")
	}
}

func TestNativeDatabaseTLSPathsResolveInsideSSLDirectory(t *testing.T) {
	sslDir := paths.GetDirectories().SSL
	for _, test := range []struct {
		name, driver, input, key string
	}{
		{"postgres", "postgres", "host=db.example.test sslmode=require sslrootcert=ca.pem", "sslrootcert=" + filepath.Join(sslDir, "ca.pem")},
		{"mssql", "mssql", "Server=db.example.test;Encrypt=True;Certificate={client.pem}", "Certificate={" + filepath.Join(sslDir, "client.pem") + "}"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := remoteURLDSN(test.driver, test.input)
			if err != nil {
				t.Fatal("normalize native database TLS path:", err)
			}
			if !strings.Contains(got, test.key) {
				t.Fatalf("normalized DSN %q does not contain configured SSL path %q", got, test.key)
			}
		})
	}
}

func TestNativeDatabaseTLSPathsRejectEscape(t *testing.T) {
	for _, test := range []struct{ driver, input string }{
		{"postgres", "host=db.example.test sslrootcert=../../outside.pem"},
		{"mssql", "Server=db.example.test;Encrypt=True;Certificate={../../outside.pem}"},
	} {
		if _, err := remoteURLDSN(test.driver, test.input); err == nil {
			t.Errorf("remoteURLDSN(%q, ...) accepted a TLS path outside config ssl directory", test.driver)
		}
	}
}
