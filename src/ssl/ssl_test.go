package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/security"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/lego"
	"github.com/miekg/dns"
)

// generateSelfSignedCert writes a self-signed certificate and key pair to the
// given directory under the filenames cert.pem and key.pem and returns their
// paths.
// generateSelfSignedCert writes a cert/key pair into dir that is actually valid
// for domain. AI.md PART 15 "Certificate Validation" requires GetTLSConfig to
// reject a cert whose CN/SAN does not match the configured FQDN, so a fixture
// carrying an unrelated CN would exercise the rejection path rather than the
// happy path the caller is testing.
func generateSelfSignedCert(t *testing.T, dir, domain string) (certFile, keyFile string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")

	cf, err := os.Create(certFile)
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	defer func() {
		if err := cf.Close(); err != nil {
			t.Errorf("close cert file: %v", err)
		}
	}()
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("pem encode cert: %v", err)
	}

	kf, err := os.Create(keyFile)
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	defer func() {
		if err := kf.Close(); err != nil {
			t.Errorf("close key file: %v", err)
		}
	}()
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("pem encode key: %v", err)
	}

	return certFile, keyFile
}

// tempDir creates a temp directory under os.TempDir()/apimgr/ and registers
// cleanup with t.Cleanup.
func tempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatalf("mkdir base: %v", err)
	}
	dir, err := os.MkdirTemp(base, "ipgaze-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove temp dir: %v", err)
		}
	})
	return dir
}

func TestNewSSLManager(t *testing.T) {
	cfg := SSLManagerConfig{Enabled: true, CertPath: "/tmp/noop"}
	m := NewSSLManager(cfg)
	if m == nil {
		t.Fatal("NewManager returned nil")
	}
}

func TestUpdateLetsEncryptConfigHotReloadsACMESettings(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{Enabled: true, MinVersion: "TLS1.3"})
	credentials := map[string]string{"DNSUPDATE_NAMESERVER": "ns.example.test"}
	m.UpdateLetsEncryptConfig(LetsEncryptConfig{
		Enabled: true, Email: "ops@example.test", Challenge: "dns-01",
		DNSProvider: "rfc2136", DNSCredentials: credentials,
	}, "replacement-encryption-key")

	if !m.config.Enabled || m.config.MinVersion != "TLS1.3" {
		t.Fatalf("hot reload changed TLS listener settings: enabled=%v min_version=%q", m.config.Enabled, m.config.MinVersion)
	}
	if !m.config.LetsEncrypt.Enabled || m.config.LetsEncrypt.Email != "ops@example.test" || m.config.LetsEncrypt.DNSProvider != "rfc2136" || m.config.EncryptionKey != "replacement-encryption-key" {
		t.Fatalf("ACME settings were not updated: %+v", m.config)
	}
	credentials["DNSUPDATE_NAMESERVER"] = "changed.example.test"
	if got := m.config.LetsEncrypt.DNSCredentials["DNSUPDATE_NAMESERVER"]; got != "ns.example.test" {
		t.Errorf("manager retained caller's credential map: %q", got)
	}
}

func TestGetTLSConfig_Disabled(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{Enabled: false})
	cfg, err := m.GetTLSConfig([]string{"example.com"})
	if err != nil {
		t.Fatalf("expected no error when SSL disabled, got: %v", err)
	}
	if cfg != nil {
		t.Fatal("expected nil TLS config when SSL disabled")
	}
}

func TestGetTLSConfig_NoLetsEncryptNoCert(t *testing.T) {
	dir := tempDir(t)
	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: false,
		},
	})

	_, err := m.GetTLSConfig([]string{"example.com"})
	if err == nil {
		t.Fatal("expected error when no cert found and Let's Encrypt disabled")
	}
}

func TestGetTLSConfig_LocalCert(t *testing.T) {
	dir := tempDir(t)

	domain := "example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatalf("mkdir local dir: %v", err)
	}

	certFile, keyFile := generateSelfSignedCert(t, localDir, domain)

	// Rename to the expected filenames: cert.pem and key.pem (already correct).
	_ = certFile
	_ = keyFile

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: false,
		},
	})

	tlsCfg, err := m.GetTLSConfig([]string{domain})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %v, want TLS 1.2", tlsCfg.MinVersion)
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Errorf("Certificates count = %d, want 1", len(tlsCfg.Certificates))
	}
}

func TestGetTLSConfig_ExplicitCertificateAndTLS13(t *testing.T) {
	dir := tempDir(t)
	certPath, keyPath := generateSelfSignedCert(t, dir, "example.com")
	m := NewSSLManager(SSLManagerConfig{
		Enabled:    true,
		CertFile:   certPath,
		KeyFile:    keyPath,
		MinVersion: "TLS1.3",
	})
	tlsCfg, err := m.GetTLSConfig([]string{"example.com"})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %d, want TLS 1.3 (%d)", tlsCfg.MinVersion, tls.VersionTLS13)
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("Certificates count = %d, want 1", len(tlsCfg.Certificates))
	}
}

func TestGetTLSConfig_ExplicitCertificateDefaultsToTLS12(t *testing.T) {
	dir := tempDir(t)
	certPath, keyPath := generateSelfSignedCert(t, dir, "example.com")
	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath})
	tlsCfg, err := m.GetTLSConfig([]string{"example.com"})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %d, want TLS 1.2 (%d)", tlsCfg.MinVersion, tls.VersionTLS12)
	}
}

func TestGetTLSConfig_ExplicitCertificateRejectsWrongFQDN(t *testing.T) {
	dir := tempDir(t)
	certPath, keyPath := generateSelfSignedCert(t, dir, "other.example.com")
	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertFile: certPath, KeyFile: keyPath})
	if _, err := m.GetTLSConfig([]string{"example.com"}); err == nil {
		t.Fatal("GetTLSConfig should reject a certificate that does not match the configured FQDN")
	}
}

func TestGetTLSConfig_ExplicitCertificateRequiresPair(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertFile: "/tmp/cert.pem"})
	if _, err := m.GetTLSConfig([]string{"example.com"}); err == nil {
		t.Fatal("GetTLSConfig with only a certificate path should fail")
	}
}

func TestTLSListenerNegotiatesHybridAndClassicalGroups(t *testing.T) {
	serverConfig, err := GenerateSelfSignedTLSConfig([]string{"localhost"})
	if err != nil {
		t.Fatalf("create server TLS config: %v", err)
	}

	for _, test := range []struct {
		name   string
		groups []tls.CurveID
		want   tls.CurveID
	}{
		{
			name:   "hybrid",
			groups: []tls.CurveID{tls.X25519MLKEM768},
			want:   tls.X25519MLKEM768,
		},
		{
			name:   "classical fallback",
			groups: []tls.CurveID{tls.X25519},
			want:   tls.X25519,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen for TLS handshake: %v", err)
			}
			defer func() {
				if err := listener.Close(); err != nil {
					t.Errorf("close TLS listener: %v", err)
				}
			}()

			serverResult := make(chan tls.ConnectionState, 1)
			serverErr := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				tlsConn := tls.Server(conn, serverConfig.Clone())
				if err := tlsConn.Handshake(); err != nil {
					serverErr <- err
					_ = tlsConn.Close()
					return
				}
				serverResult <- tlsConn.ConnectionState()
				_ = tlsConn.Close()
			}()

			clientConfig := &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true, //nolint:gosec
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   test.groups,
			}
			clientConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), clientConfig)
			if err != nil {
				t.Fatalf("complete TLS handshake: %v", err)
			}
			clientState := clientConn.ConnectionState()
			if err := clientConn.Close(); err != nil {
				t.Errorf("close TLS client: %v", err)
			}

			select {
			case err := <-serverErr:
				t.Fatalf("server TLS handshake: %v", err)
			case serverState := <-serverResult:
				if serverState.Version != tls.VersionTLS13 {
					t.Errorf("server negotiated TLS version = %x, want TLS 1.3", serverState.Version)
				}
				if serverState.CurveID != test.want {
					t.Errorf("server negotiated group = %v, want %v", serverState.CurveID, test.want)
				}
			}
			if clientState.CurveID != test.want {
				t.Errorf("client negotiated group = %v, want %v", clientState.CurveID, test.want)
			}
		})
	}
}

func TestGetTLSConfig_AppManagedLECert(t *testing.T) {
	dir := tempDir(t)

	domain := "le-test.example.com"
	leDir := filepath.Join(dir, "letsencrypt", domain)
	if err := os.MkdirAll(leDir, 0700); err != nil {
		t.Fatalf("mkdir letsencrypt dir: %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certFile := filepath.Join(leDir, "fullchain.pem")
	keyFile := filepath.Join(leDir, "privkey.pem")

	cf, err := os.Create(certFile)
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	if err := cf.Close(); err != nil {
		t.Fatalf("close cert file: %v", err)
	}

	kf, err := os.Create(keyFile)
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := kf.Close(); err != nil {
		t.Fatalf("close key file: %v", err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: false,
		},
	})

	tlsCfg, err := m.GetTLSConfig([]string{domain})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}
}

func TestGetTLSConfigSkipsInvalidHigherPriorityCertificate(t *testing.T) {
	dir := tempDir(t)
	domain := "ipgaze-cert-fallback.invalid"

	managedDir := filepath.Join(dir, "letsencrypt", domain)
	if err := os.MkdirAll(managedDir, 0700); err != nil {
		t.Fatalf("mkdir managed certificate dir: %v", err)
	}
	wrongCert, wrongKey := generateSelfSignedCert(t, managedDir, "wrong-host.invalid")
	if err := os.Rename(wrongCert, filepath.Join(managedDir, "fullchain.pem")); err != nil {
		t.Fatalf("rename managed certificate: %v", err)
	}
	if err := os.Rename(wrongKey, filepath.Join(managedDir, "privkey.pem")); err != nil {
		t.Fatalf("rename managed key: %v", err)
	}

	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatalf("mkdir local certificate dir: %v", err)
	}
	_, _ = generateSelfSignedCert(t, localDir, domain)

	manager := NewSSLManager(SSLManagerConfig{Enabled: true, CertPath: dir})
	tlsConfig, err := manager.GetTLSConfig([]string{domain})
	if err != nil {
		t.Fatalf("GetTLSConfig should skip the wrong-host higher-priority certificate: %v", err)
	}
	if len(tlsConfig.Certificates) != 1 {
		t.Fatalf("loaded certificates = %d, want 1", len(tlsConfig.Certificates))
	}
	leaf, err := x509.ParseCertificate(tlsConfig.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse selected certificate: %v", err)
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		t.Fatalf("selected certificate does not match %q: %v", domain, err)
	}
}

func TestAutomaticTLSConfigUsesUpdatedDomainsWithoutRestart(t *testing.T) {
	dir := tempDir(t)
	oldDomain := "old.example.test"
	newDomain := "new.example.test"
	for _, domain := range []string{oldDomain, newDomain} {
		sourceDir := filepath.Join(dir, "source", domain)
		if err := os.MkdirAll(sourceDir, 0700); err != nil {
			t.Fatal(err)
		}
		cert, key := generateSelfSignedCert(t, sourceDir, domain)
		targetDir := filepath.Join(dir, "letsencrypt", domain)
		if err := os.MkdirAll(targetDir, 0700); err != nil {
			t.Fatal(err)
		}
		certData, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		keyData, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, "fullchain.pem"), certData, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, "privkey.pem"), keyData, 0600); err != nil {
			t.Fatal(err)
		}
	}

	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertPath: dir})
	tlsConfig, err := m.GetTLSConfig([]string{oldDomain})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	m.UpdateDomains([]string{newDomain})
	cert, err := tlsConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: newDomain})
	if err != nil {
		t.Fatalf("GetCertificate after domain update: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse updated certificate: %v", err)
	}
	if leaf.Subject.CommonName != newDomain {
		t.Fatalf("certificate CN = %q, want %q", leaf.Subject.CommonName, newDomain)
	}
}

func TestIssueCertificateUsesUpdatedDomainSet(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "ACME endpoint unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()
	dir := tempDir(t)
	previousDomain := "old-managed.example.test"
	previousDir := filepath.Join(dir, "letsencrypt", previousDomain)
	if err := os.MkdirAll(previousDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"fullchain.pem": "old certificate", "privkey.pem": "old key"} {
		if err := os.WriteFile(filepath.Join(previousDir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled:  true,
			Email:    "test@example.com",
			caDirURL: server.URL,
		},
	})
	if err := m.IssueCertificate([]string{previousDomain}, []string{"new.example.test"}); err == nil {
		t.Fatal("IssueCertificate should attempt ACME with the updated domain set")
	}
}

func TestIssueCertificateDoesNotReplaceExternalCertificate(t *testing.T) {
	dir := tempDir(t)
	previousDomain := "external.example.test"
	previousDir := filepath.Join(dir, "local", previousDomain)
	if err := os.MkdirAll(previousDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"cert.pem": "external certificate", "key.pem": "external key"} {
		if err := os.WriteFile(filepath.Join(previousDir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: true,
		},
	})
	if err := m.IssueCertificate([]string{previousDomain}, []string{"new.example.test"}); err != nil {
		t.Fatalf("IssueCertificate with external certificate should not issue: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "letsencrypt", "new.example.test")); !os.IsNotExist(err) {
		t.Fatalf("external certificate caused managed certificate creation, stat error: %v", err)
	}
}

// TestGetTLSConfig_LetsEncryptEnabled verifies the Let's Encrypt issuance
// path is exercised (ACME client construction against a hermetic local
// directory endpoint) without ever contacting the real Let's Encrypt API.
// A full successful issuance isn't reproducible without a mock ACME server
// implementing the whole protocol, so this asserts the call reaches the ACME
// client and fails on the injected directory endpoint with a wrapped error,
// rather than asserting success.
func TestGetTLSConfig_LetsEncryptEnabled(t *testing.T) {
	dir := tempDir(t)

	acmeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "acme directory unavailable", http.StatusInternalServerError)
	}))
	defer acmeSrv.Close()

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled:  true,
			Email:    "test@example.com",
			caDirURL: acmeSrv.URL,
		},
	})

	_, err := m.GetTLSConfig([]string{"example.com"})
	if err == nil {
		t.Fatal("expected error from GetTLSConfig against a broken ACME directory endpoint")
	}
}

func TestGetHTTPHandler_NilCertManager(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{})
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fallback"))
	})

	h := m.GetHTTPHandler(fallback)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "fallback" {
		t.Errorf("body = %q, want %q", rec.Body.String(), "fallback")
	}
}

func TestGetHTTPHandlerKeepsACMEChallengeOnHTTPAndRedirectsOtherRequests(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{})
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	redirectCalls := 0
	h := m.GetHTTPHandler(fallback, func(w http.ResponseWriter, _ *http.Request) bool {
		redirectCalls++
		w.Header().Set("Location", "https://example.test/path")
		w.WriteHeader(http.StatusPermanentRedirect)
		return true
	})

	challenge := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token", nil)
	challengeResponse := httptest.NewRecorder()
	h.ServeHTTP(challengeResponse, challenge)
	if challengeResponse.Code != http.StatusNotFound {
		t.Fatalf("ACME challenge fallback status = %d, want 404", challengeResponse.Code)
	}
	if redirectCalls != 0 {
		t.Fatal("ACME challenge path was sent to the HTTPS redirect")
	}

	request := httptest.NewRequest(http.MethodGet, "/path", nil)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect || redirectCalls != 1 {
		t.Fatalf("normal request status/callback count = %d/%d, want 308/1", response.Code, redirectCalls)
	}
}

func TestGetHTTPHandler_WithCertManager(t *testing.T) {
	dir := tempDir(t)

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: true,
			Email:   "test@example.com",
		},
	})

	_, _ = m.GetTLSConfig([]string{"example.com"})

	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	h := m.GetHTTPHandler(fallback)
	if h == nil {
		t.Fatal("GetHTTPHandler returned nil")
	}
}

func TestNewChallengeServer(t *testing.T) {
	cs := NewChallengeServer()
	if cs == nil {
		t.Fatal("NewChallengeServer returned nil")
	}
}

func TestSetChallengeProviderBorrowsServerListener(t *testing.T) {
	for _, challengeType := range []string{"http-01", "tls-alpn-01"} {
		t.Run(challengeType, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen test socket: %v", err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("generate ACME account key: %v", err)
			}
			client, err := lego.NewClient(lego.NewConfig(&acmeUser{email: "test@example.test", key: key}))
			if err != nil {
				t.Fatalf("create ACME client: %v", err)
			}
			acquired, released := false, false
			acquire := func() (net.Listener, func(), error) {
				acquired = true
				return listener, func() {
					released = true
					_ = listener.Close()
				}, nil
			}
			managerConfig := SSLManagerConfig{LetsEncrypt: LetsEncryptConfig{Challenge: challengeType}}
			if challengeType == "http-01" {
				managerConfig.HTTPChallengeListener = acquire
			} else {
				managerConfig.TLSALPNChallengeListener = acquire
			}
			manager := NewSSLManager(managerConfig)
			cleanup, err := manager.setChallengeProvider(client)
			if err != nil {
				t.Fatalf("set challenge provider: %v", err)
			}
			if !acquired {
				t.Fatal("challenge provider did not acquire the server listener")
			}
			cleanup()
			if !released {
				t.Fatal("challenge provider did not release the server listener")
			}
		})
	}
}

func TestChallengeServer_SetAndServe(t *testing.T) {
	cs := NewChallengeServer()
	cs.SetToken("mytoken", "mytoken.authkey")

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/mytoken", nil)
	rec := httptest.NewRecorder()

	handled := cs.ServeHTTP(rec, req)
	if !handled {
		t.Fatal("ServeHTTP returned false for ACME path")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != "mytoken.authkey" {
		t.Errorf("body = %q, want %q", rec.Body.String(), "mytoken.authkey")
	}
}

func TestChallengeServer_MissingToken(t *testing.T) {
	cs := NewChallengeServer()

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/unknown", nil)
	rec := httptest.NewRecorder()

	handled := cs.ServeHTTP(rec, req)
	if !handled {
		t.Fatal("ServeHTTP returned false for ACME path")
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestChallengeServer_NonACMEPath(t *testing.T) {
	cs := NewChallengeServer()

	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rec := httptest.NewRecorder()

	handled := cs.ServeHTTP(rec, req)
	if handled {
		t.Fatal("ServeHTTP returned true for non-ACME path")
	}
}

func TestChallengeServer_ClearToken(t *testing.T) {
	cs := NewChallengeServer()
	cs.SetToken("tok", "auth")
	cs.ClearToken("tok")

	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok", nil)
	rec := httptest.NewRecorder()

	cs.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 after ClearToken", rec.Code)
	}
}

func TestParseChallenge(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"http-01", "http-01"},
		{"http01", "http-01"},
		{"http", "http-01"},
		{"HTTP", "http-01"},
		{"tls-alpn-01", "tls-alpn-01"},
		{"tlsalpn01", "tls-alpn-01"},
		{"tls-alpn", "tls-alpn-01"},
		{"tls", "tls-alpn-01"},
		{"TLS", "tls-alpn-01"},
		{"dns-01", "dns-01"},
		{"dns01", "dns-01"},
		{"dns", "dns-01"},
		{"DNS", "dns-01"},
		{"unknown", "http-01"},
		{"", "http-01"},
		{"  http-01  ", "http-01"},
	}

	for _, tc := range tests {
		got := ParseChallenge(tc.input)
		if got != tc.want {
			t.Errorf("ParseChallenge(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestFileExists(t *testing.T) {
	dir := tempDir(t)

	existing := filepath.Join(dir, "exists.txt")
	if err := os.WriteFile(existing, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	if !fileExists(existing) {
		t.Errorf("fileExists(%q) = false, want true", existing)
	}

	missing := filepath.Join(dir, "nope.txt")
	if fileExists(missing) {
		t.Errorf("fileExists(%q) = true, want false", missing)
	}
}

func TestFindCertByPriority_Priority3(t *testing.T) {
	dir := tempDir(t)

	domain := "p3.example.com"
	leDir := filepath.Join(dir, "letsencrypt", domain)
	if err := os.MkdirAll(leDir, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(leDir, "fullchain.pem"), []byte("cert"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leDir, "privkey.pem"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	cert, key := m.findCertByPriority([]string{domain})
	if cert == "" || key == "" {
		t.Error("findCertByPriority did not find priority-3 cert")
	}
}

func TestFindCertByPriority_Priority4(t *testing.T) {
	dir := tempDir(t)

	domain := "p4.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(localDir, "cert.pem"), []byte("cert"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "key.pem"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	cert, key := m.findCertByPriority([]string{domain})
	if cert == "" || key == "" {
		t.Error("findCertByPriority did not find priority-4 cert")
	}
}

func TestFindCertByPriority_NoCert(t *testing.T) {
	dir := tempDir(t)

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	cert, key := m.findCertByPriority([]string{"no-cert.example.com"})
	if cert != "" || key != "" {
		t.Errorf("expected empty paths, got cert=%q key=%q", cert, key)
	}
}

func TestFindCertByPriority_EmptyDomains(t *testing.T) {
	dir := tempDir(t)

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	cert, key := m.findCertByPriority([]string{})
	if cert != "" || key != "" {
		t.Errorf("expected empty paths for no domains, got cert=%q key=%q", cert, key)
	}
}

func TestFindCertByPriority_EmptyCertPath(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: "",
	})

	cert, key := m.findCertByPriority([]string{"example.com"})
	if cert != "" || key != "" {
		t.Errorf("expected empty paths when CertPath is empty, got cert=%q key=%q", cert, key)
	}
}

func TestRenewIfExpiring_NoCert(t *testing.T) {
	dir := tempDir(t)

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	err := m.RenewIfExpiring([]string{"no-cert.example.com"}, 7)
	if err != nil {
		t.Errorf("RenewIfExpiring with no cert should be no-op, got: %v", err)
	}
}

func TestRenewIfExpiringContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var manager SSLManager
	if err := manager.RenewIfExpiringContext(ctx, []string{"example.test"}, 7); !errors.Is(err, context.Canceled) {
		t.Fatalf("RenewIfExpiringContext error = %v, want context.Canceled", err)
	}
}

func TestIssueCertificateContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var manager SSLManager
	if err := manager.IssueCertificateContext(ctx, []string{"old.example.test"}, []string{"new.example.test"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("IssueCertificateContext error = %v, want context.Canceled", err)
	}
}

func TestCertExpiry_NoCert(t *testing.T) {
	dir := tempDir(t)
	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertPath: dir})

	_, _, ok := m.CertExpiry([]string{"no-cert.example.com"})
	if ok {
		t.Error("expected ok=false when no certificate exists")
	}
}

func TestCertExpiry_ExistingCert(t *testing.T) {
	dir := tempDir(t)

	domain := "expiry-check.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wantNotAfter := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     wantNotAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cf, err := os.Create(filepath.Join(localDir, "cert.pem"))
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	if err := cf.Close(); err != nil {
		t.Fatalf("close cert file: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	kf, err := os.Create(filepath.Join(localDir, "key.pem"))
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := kf.Close(); err != nil {
		t.Fatalf("close key file: %v", err)
	}

	m := NewSSLManager(SSLManagerConfig{Enabled: true, CertPath: dir})

	fqdn, notAfter, ok := m.CertExpiry([]string{domain})
	if !ok {
		t.Fatal("expected ok=true for an existing certificate")
	}
	if fqdn != domain {
		t.Errorf("fqdn = %q, want %q", fqdn, domain)
	}
	if !notAfter.Equal(wantNotAfter) {
		t.Errorf("notAfter = %v, want %v", notAfter, wantNotAfter)
	}
}

func TestRenewIfExpiring_NotExpiring(t *testing.T) {
	dir := tempDir(t)

	domain := "renew-test.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cf, err := os.Create(filepath.Join(localDir, "cert.pem"))
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	if err := cf.Close(); err != nil {
		t.Fatalf("close cert file: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	kf, err := os.Create(filepath.Join(localDir, "key.pem"))
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := kf.Close(); err != nil {
		t.Fatalf("close key file: %v", err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: false,
		},
	})

	if err := m.RenewIfExpiring([]string{domain}, 7); err != nil {
		t.Errorf("RenewIfExpiring non-expiring cert: %v", err)
	}
}

func TestRenewIfExpiring_Expiring_ExistingCertStillLoads(t *testing.T) {
	dir := tempDir(t)

	domain := "expiring.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cf, err := os.Create(filepath.Join(localDir, "cert.pem"))
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	if err := cf.Close(); err != nil {
		t.Fatalf("close cert file: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	kf, err := os.Create(filepath.Join(localDir, "key.pem"))
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := kf.Close(); err != nil {
		t.Fatalf("close key file: %v", err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: false,
		},
	})

	if err := m.RenewIfExpiring([]string{domain}, 7); err != nil {
		t.Errorf("expiring cert that still exists should load without error, got: %v", err)
	}
}

func TestRenewIfExpiring_Expiring_LEEnabled(t *testing.T) {
	dir := tempDir(t)

	domain := "expiring-le.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(5),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	cf, err := os.Create(filepath.Join(localDir, "cert.pem"))
	if err != nil {
		t.Fatalf("create cert file: %v", err)
	}
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatalf("encode cert: %v", err)
	}
	if err := cf.Close(); err != nil {
		t.Fatalf("close cert file: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	kf, err := os.Create(filepath.Join(localDir, "key.pem"))
	if err != nil {
		t.Fatalf("create key file: %v", err)
	}
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatalf("encode key: %v", err)
	}
	if err := kf.Close(); err != nil {
		t.Fatalf("close key file: %v", err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: true,
			Email:   "test@example.com",
		},
	})

	if err := m.RenewIfExpiring([]string{domain}, 7); err != nil {
		t.Errorf("RenewIfExpiring with LE enabled on expiring cert: %v", err)
	}
}

func TestRenewIfExpiring_InvalidPEM(t *testing.T) {
	dir := tempDir(t)

	domain := "bad-pem.example.com"
	localDir := filepath.Join(dir, "local", domain)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(localDir, "cert.pem"), []byte("not-pem"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "key.pem"), []byte("not-pem"), 0600); err != nil {
		t.Fatal(err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
	})

	if err := m.RenewIfExpiring([]string{domain}, 7); err != nil {
		t.Errorf("invalid PEM should be silently ignored (nil block), got: %v", err)
	}
}

// TestRenewIfExpiring_Expiring_AppManagedLE_ForcesReissue guards the fix for
// the renewal bug where an expiring app-managed Let's Encrypt cert (priority-3
// path {config_dir}/ssl/letsencrypt/{fqdn}/) was never actually reissued:
// RenewIfExpiring called GetTLSConfig, which re-found the same on-disk file via
// findCertByPriority and merely reloaded it. RenewIfExpiring must now call the
// ACME issuance path directly. With no reachable ACME server in the test
// environment, that attempt fails — so a non-nil error here proves reissuance
// was actually attempted (the old code returned nil by silently reloading).
func TestRenewIfExpiring_Expiring_AppManagedLE_ForcesReissue(t *testing.T) {
	dir := tempDir(t)

	domain := "app-managed-le.example.com"
	leDir := filepath.Join(dir, "letsencrypt", domain)
	if err := os.MkdirAll(leDir, 0700); err != nil {
		t.Fatal(err)
	}

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(6),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3 * 24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)

	cf, _ := os.Create(filepath.Join(leDir, "fullchain.pem"))
	if err := pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if err := cf.Close(); err != nil {
		t.Fatal(err)
	}

	privDER, _ := x509.MarshalECPrivateKey(priv)
	kf, _ := os.Create(filepath.Join(leDir, "privkey.pem"))
	if err := pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}); err != nil {
		t.Fatal(err)
	}
	if err := kf.Close(); err != nil {
		t.Fatal(err)
	}

	m := NewSSLManager(SSLManagerConfig{
		Enabled:  true,
		CertPath: dir,
		LetsEncrypt: LetsEncryptConfig{
			Enabled: true,
			Email:   "test@example.com",
		},
	})
	// Point the ACME directory at an unroutable address so issuance fails fast
	// without touching the real Let's Encrypt servers from a unit test.
	m.config.LetsEncrypt.caDirURL = "https://127.0.0.1:1/directory"

	err := m.RenewIfExpiring([]string{domain}, 7)
	if err == nil {
		t.Fatal("expiring app-managed LE cert must attempt reissuance (expected an ACME error with no reachable CA), got nil — renewal path not triggered")
	}
}

func TestGenerateSelfSignedTLSConfig_Basic(t *testing.T) {
	tlsCfg, err := GenerateSelfSignedTLSConfig(nil)
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLSConfig: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Errorf("expected 1 certificate, got %d", len(tlsCfg.Certificates))
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %d, want TLS 1.2 (%d)", tlsCfg.MinVersion, tls.VersionTLS12)
	}
}

func TestGenerateSelfSignedTLSConfig_WithHosts(t *testing.T) {
	hosts := []string{"example.com", "192.168.1.1", "localhost"}
	tlsCfg, err := GenerateSelfSignedTLSConfig(hosts)
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLSConfig: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}

	// Parse the certificate to verify hosts
	cert := tlsCfg.Certificates[0]
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	// Should include localhost (always added)
	foundLocalhost := false
	for _, dns := range parsed.DNSNames {
		if dns == "localhost" {
			foundLocalhost = true
		}
	}
	if !foundLocalhost {
		t.Error("certificate should include localhost in DNSNames")
	}

	// Should include example.com
	foundExample := false
	for _, dns := range parsed.DNSNames {
		if dns == "example.com" {
			foundExample = true
		}
	}
	if !foundExample {
		t.Error("certificate should include example.com in DNSNames")
	}

	// Should include 127.0.0.1 and 192.168.1.1 in IPAddresses
	if len(parsed.IPAddresses) < 2 {
		t.Errorf("expected at least 2 IP addresses, got %d", len(parsed.IPAddresses))
	}
}

func TestGenerateSelfSignedTLSConfig_EmptyStringHost(t *testing.T) {
	// Empty string should be filtered out
	hosts := []string{"", "valid.com", ""}
	tlsCfg, err := GenerateSelfSignedTLSConfig(hosts)
	if err != nil {
		t.Fatalf("GenerateSelfSignedTLSConfig: %v", err)
	}
	if tlsCfg == nil {
		t.Fatal("expected non-nil TLS config")
	}
}

// encryptDNSCredentialsForTest is a test helper that mirrors the encryption
// side of the dns_credentials flow (normally performed by the config/API
// layer, not by ssl.go itself): JSON-encode a credential map, encrypt it with
// security.EncryptWithSecret using the dnsCredentialsInfo scope, and
// base64-encode both the key and ciphertext the way server.yml stores them.
func encryptDNSCredentialsForTest(t *testing.T, creds map[string]string) (keyB64, ciphertextB64 string) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	plaintext, err := json.Marshal(creds)
	if err != nil {
		t.Fatalf("marshal creds: %v", err)
	}
	ciphertext, err := security.EncryptWithSecret(key, plaintext, dnsCredentialsInfo)
	if err != nil {
		t.Fatalf("EncryptWithSecret: %v", err)
	}
	return base64.StdEncoding.EncodeToString(key), base64.StdEncoding.EncodeToString(ciphertext)
}

func TestDecryptDNSCredentials_RoundTrip(t *testing.T) {
	keyB64, ciphertextB64 := encryptDNSCredentialsForTest(t, map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": "super-secret-token",
	})

	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: keyB64,
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "cloudflare",
			DNSCredentialsEncrypted: ciphertextB64,
		},
	})

	creds, err := m.decryptDNSCredentials()
	if err != nil {
		t.Fatalf("decryptDNSCredentials: %v", err)
	}
	if creds["CLOUDFLARE_DNS_API_TOKEN"] != "super-secret-token" {
		t.Errorf("decrypted credentials = %v, want CLOUDFLARE_DNS_API_TOKEN=super-secret-token", creds)
	}
}

func TestDecryptDNSCredentials_FlatEncryptedMap(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sealed, err := security.EncryptWithSecret(key, []byte("token-value"), "dns_credentials:CF_DNS_API_TOKEN")
	if err != nil {
		t.Fatalf("encrypt credential: %v", err)
	}
	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: base64.StdEncoding.EncodeToString(key),
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider: "cloudflare",
			DNSCredentials: map[string]string{
				"CF_DNS_API_TOKEN": "enc:v1:" + base64.StdEncoding.EncodeToString(sealed),
			},
		},
	})
	credentials, err := m.decryptDNSCredentials()
	if err != nil {
		t.Fatalf("decrypt flat credentials: %v", err)
	}
	if credentials["CF_DNS_API_TOKEN"] != "token-value" {
		t.Fatalf("decrypted credential = %q", credentials["CF_DNS_API_TOKEN"])
	}
}

func TestDNSProviderRestoresEnvironment(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sealed, err := security.EncryptWithSecret(key, []byte("temporary-token"), "dns_credentials:CF_DNS_API_TOKEN")
	if err != nil {
		t.Fatalf("encrypt credential: %v", err)
	}
	t.Setenv("CF_DNS_API_TOKEN", "preexisting-token")
	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: base64.StdEncoding.EncodeToString(key),
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider: "cloudflare",
			DNSCredentials: map[string]string{
				"CF_DNS_API_TOKEN": "enc:v1:" + base64.StdEncoding.EncodeToString(sealed),
			},
		},
	})
	if err := m.ValidateDNSCredentials(); err != nil {
		t.Fatalf("ValidateDNSCredentials: %v", err)
	}
	if got := os.Getenv("CF_DNS_API_TOKEN"); got != "preexisting-token" {
		t.Fatalf("provider environment value = %q, want restored value", got)
	}
}

func TestDecryptDNSCredentials_NoCredentialsConfigured(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
		LetsEncrypt:   LetsEncryptConfig{DNSProvider: "cloudflare"},
	})
	if _, err := m.decryptDNSCredentials(); err == nil {
		t.Fatal("expected error when dns_credentials is not configured")
	}
}

func TestDecryptDNSCredentials_NoEncryptionKey(t *testing.T) {
	_, ciphertextB64 := encryptDNSCredentialsForTest(t, map[string]string{"FOO": "bar"})
	m := NewSSLManager(SSLManagerConfig{
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "cloudflare",
			DNSCredentialsEncrypted: ciphertextB64,
		},
	})
	if _, err := m.decryptDNSCredentials(); err == nil {
		t.Fatal("expected error when security.encryption_key is not configured")
	}
}

func TestDecryptDNSCredentials_WrongKeyFails(t *testing.T) {
	_, ciphertextB64 := encryptDNSCredentialsForTest(t, map[string]string{"FOO": "bar"})
	wrongKey := make([]byte, 32)
	if _, err := rand.Read(wrongKey); err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: base64.StdEncoding.EncodeToString(wrongKey),
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "cloudflare",
			DNSCredentialsEncrypted: ciphertextB64,
		},
	})
	if _, err := m.decryptDNSCredentials(); err == nil {
		t.Fatal("expected error when decrypting with the wrong key")
	}
}

func TestValidateDNSCredentials_Success(t *testing.T) {
	keyB64, ciphertextB64 := encryptDNSCredentialsForTest(t, map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": "token-value",
	})

	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: keyB64,
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "cloudflare",
			DNSCredentialsEncrypted: ciphertextB64,
		},
	})

	var issuedAt string
	m.config.OnDNSCertificateIssued = func(timestamp string) {
		issuedAt = timestamp
	}

	// dnsProvider() injects credentials into real process env vars per lego's
	// convention; clean up so later tests in this package aren't affected.
	t.Cleanup(func() {
		if err := os.Unsetenv("CLOUDFLARE_DNS_API_TOKEN"); err != nil {
			t.Errorf("unset cloudflare token: %v", err)
		}
	})

	if err := m.ValidateDNSCredentials(); err != nil {
		t.Fatalf("ValidateDNSCredentials: %v", err)
	}
	if issuedAt != "" {
		t.Error("credential validation alone must not set the certificate issuance timestamp")
	}
}

func TestValidateDNSCredentials_MalformedCredentialsFails(t *testing.T) {
	// Missing required cloudflare env vars — provider construction should fail
	// without any network call.
	keyB64, ciphertextB64 := encryptDNSCredentialsForTest(t, map[string]string{
		"UNRELATED_VAR": "value",
	})

	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: keyB64,
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "cloudflare",
			DNSCredentialsEncrypted: ciphertextB64,
		},
	})

	// Ensure no leftover cloudflare env vars from other tests or the host
	// environment mask the missing-credentials failure this test asserts.
	for _, key := range []string{"CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL"} {
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
	}

	callbackInvoked := false
	m.config.OnDNSCertificateIssued = func(string) { callbackInvoked = true }

	if err := m.ValidateDNSCredentials(); err == nil {
		t.Fatal("expected error for malformed/incomplete dns credentials")
	}
	if callbackInvoked {
		t.Error("OnDNSCertificateIssued must not be called on validation failure")
	}
}

func TestValidateDNSCredentials_NoDNSProviderFails(t *testing.T) {
	m := NewSSLManager(SSLManagerConfig{
		EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
	})
	if err := m.ValidateDNSCredentials(); err == nil {
		t.Fatal("expected error when no dns_provider is configured")
	}
}

func TestSafeDNSProviderErrorReportsOnlyCredentialVariable(t *testing.T) {
	secret := "sensitive-provider-value"
	err := safeDNSProviderError("cloudflare", errors.New("invalid CLOUDFLARE_DNS_API_TOKEN value "+secret), map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": secret,
	})
	want := `dns provider "cloudflare": invalid or missing credential variable CLOUDFLARE_DNS_API_TOKEN`
	if err.Error() != want {
		t.Fatalf("safeDNSProviderError() = %q, want %q", err, want)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("safeDNSProviderError() exposed credential value: %v", err)
	}
}

func TestSafeDNSProviderErrorDoesNotAlterVariableContainingCredentialText(t *testing.T) {
	err := safeDNSProviderError("cloudflare", errors.New("invalid CLOUDFLARE_DNS_API_TOKEN value API"), map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": "API",
	})
	want := `dns provider "cloudflare": invalid or missing credential variable CLOUDFLARE_DNS_API_TOKEN`
	if err.Error() != want {
		t.Fatalf("safeDNSProviderError() = %q, want %q", err, want)
	}
}

func TestSafeDNSProviderErrorOmitsUnrecognizedProviderText(t *testing.T) {
	secret := "sensitive-provider-value"
	err := safeDNSProviderError("cloudflare", errors.New("API response echoed "+secret), map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": secret,
	})
	want := `dns provider "cloudflare": credential validation failed`
	if err.Error() != want {
		t.Fatalf("safeDNSProviderError() = %q, want %q", err, want)
	}
}

func TestRFC2136CredentialAliasesAndDefaultPort(t *testing.T) {
	for _, variable := range []string{"DNSUPDATE_NAMESERVER", "RFC2136_NAMESERVER"} {
		t.Run(variable, func(t *testing.T) {
			credentials := map[string]string{variable: "127.0.0.1"}
			got, err := normalizeRFC2136Credentials(credentials)
			if err != nil {
				t.Fatalf("normalizeRFC2136Credentials: %v", err)
			}
			for _, alias := range []string{"DNSUPDATE_NAMESERVER", "RFC2136_NAMESERVER"} {
				if got[alias] != "127.0.0.1:53" {
					t.Errorf("%s = %q, want default port 53", alias, got[alias])
				}
			}
		})
	}
}

func TestRFC2136CredentialAliasConflictDoesNotExposeValues(t *testing.T) {
	_, err := normalizeRFC2136Credentials(map[string]string{
		"DNSUPDATE_TSIG_SECRET": "first-sensitive-value",
		"RFC2136_TSIG_SECRET":   "second-sensitive-value",
	})
	if err == nil {
		t.Fatal("expected conflicting aliases to fail")
	}
	if strings.Contains(err.Error(), "sensitive-value") {
		t.Fatalf("alias conflict exposed credential material: %v", err)
	}
}

func TestRFC2136ProviderNeverReceivesTSIGFilePath(t *testing.T) {
	t.Setenv("DNSUPDATE_TSIG_FILE", "inherited-dnsupdate-path")
	t.Setenv("RFC2136_TSIG_FILE", "inherited-rfc2136-path")
	keyB64, encrypted := encryptDNSCredentialsForTest(t, map[string]string{
		"DNSUPDATE_NAMESERVER":  "127.0.0.1:53",
		"DNSUPDATE_TSIG_KEY":    "acme",
		"DNSUPDATE_TSIG_SECRET": "secret",
		"DNSUPDATE_TSIG_FILE":   "/etc/certbot/dns.conf",
	})
	manager := NewSSLManager(SSLManagerConfig{
		EncryptionKey: keyB64,
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "rfc2136",
			DNSCredentialsEncrypted: encrypted,
		},
	})
	originalConstructor := dnsProviderConstructor
	t.Cleanup(func() { dnsProviderConstructor = originalConstructor })
	dnsProviderConstructor = func(name string) (challenge.Provider, error) {
		if name != "rfc2136" {
			t.Errorf("provider name = %q, want rfc2136", name)
		}
		for _, key := range []string{"DNSUPDATE_TSIG_FILE", "RFC2136_TSIG_FILE"} {
			if value, exists := os.LookupEnv(key); exists {
				t.Errorf("lego constructor saw %s=%q", key, value)
			}
		}
		if os.Getenv("DNSUPDATE_TSIG_KEY") != "acme" || os.Getenv("RFC2136_TSIG_SECRET") != "secret" {
			t.Error("lego constructor did not receive imported TSIG credentials")
		}
		return nil, nil
	}
	if _, err := manager.dnsProvider(); err != nil {
		t.Fatalf("construct provider: %v", err)
	}
	if got := os.Getenv("DNSUPDATE_TSIG_FILE"); got != "inherited-dnsupdate-path" {
		t.Errorf("restored DNSUPDATE_TSIG_FILE = %q", got)
	}
	if got := os.Getenv("RFC2136_TSIG_FILE"); got != "inherited-rfc2136-path" {
		t.Errorf("restored RFC2136_TSIG_FILE = %q", got)
	}
}

func TestRFC2136ProviderNamesAreRegistered(t *testing.T) {
	for _, providerName := range []string{"rfc2136", "dnsupdate"} {
		t.Run(providerName, func(t *testing.T) {
			keyB64, encrypted := encryptDNSCredentialsForTest(t, map[string]string{
				"DNSUPDATE_NAMESERVER": "127.0.0.1:53",
			})
			manager := NewSSLManager(SSLManagerConfig{
				EncryptionKey: keyB64,
				LetsEncrypt: LetsEncryptConfig{
					DNSProvider:             providerName,
					DNSCredentialsEncrypted: encrypted,
				},
			})
			if err := manager.ValidateDNSCredentials(); err != nil {
				t.Fatalf("ValidateDNSCredentials: %v", err)
			}
		})
	}
}

func TestRFC2136SignedUpdateInsertsThenRemovesChallengeTXT(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("rfc2136-integration-secret"))
	updates := make(chan *dns.Msg, 2)
	address := startRFC2136TestServer(t, map[string]string{"acme.example.test.": secret}, func(request *dns.Msg) {
		updates <- request.Copy()
	})
	provider := newRFC2136TestProvider(t, address, "acme.example.test.", secret)
	if err := provider.Present(context.Background(), "example.test", "token", "authorization-value"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if err := provider.CleanUp(context.Background(), "example.test", "token", "authorization-value"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	insert, remove := <-updates, <-updates
	if insert.IsTsig() == nil || remove.IsTsig() == nil {
		t.Fatal("expected both dynamic updates to be TSIG signed")
	}
	if insert.Opcode != dns.OpcodeUpdate || remove.Opcode != dns.OpcodeUpdate {
		t.Fatalf("opcodes = %d, %d; want DNS UPDATE", insert.Opcode, remove.Opcode)
	}
	if len(insert.Ns) != 2 || len(remove.Ns) != 1 {
		t.Fatalf("update sections contain %d insert records and %d remove records, want 2 and 1", len(insert.Ns), len(remove.Ns))
	}
	challengeName := "_acme-challenge.example.test."
	if insert.Ns[0].Header().Name != challengeName || insert.Ns[0].Header().Class != dns.ClassANY || insert.Ns[0].Header().Rrtype != dns.TypeTXT {
		t.Fatalf("insert cleanup prerequisite = %s, want TXT RRset removal for %s", insert.Ns[0], challengeName)
	}
	insertedTXT, ok := insert.Ns[1].(*dns.TXT)
	if !ok || insertedTXT.Hdr.Name != challengeName || insertedTXT.Hdr.Class != dns.ClassINET || len(insertedTXT.Txt) != 1 {
		t.Fatalf("inserted record = %v, want one TXT value for %s", insert.Ns[1], challengeName)
	}
	removedTXT, ok := remove.Ns[0].(*dns.TXT)
	if !ok || removedTXT.Hdr.Name != challengeName || removedTXT.Hdr.Class != dns.ClassNONE || len(removedTXT.Txt) != 1 {
		t.Fatalf("removed record = %v, want one exact TXT value for %s", remove.Ns[0], challengeName)
	}
	if insertedTXT.Txt[0] != removedTXT.Txt[0] {
		t.Fatalf("removed TXT value %q differs from inserted value %q", removedTXT.Txt[0], insertedTXT.Txt[0])
	}
}

func TestRFC2136WrongTSIGKeyReturnsBADSIG(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("expected-rfc2136-secret"))
	address := startRFC2136TestServer(t, map[string]string{"acme.example.test.": secret}, nil)
	wrongSecret := base64.StdEncoding.EncodeToString([]byte("wrong-rfc2136-secret"))
	provider := newRFC2136TestProvider(t, address, "acme.example.test.", wrongSecret)
	err := provider.Present(context.Background(), "example.test", "token", "authorization-value")
	if err == nil || !strings.Contains(err.Error(), "BADSIG") {
		t.Fatalf("Present error = %v, want sanitized BADSIG", err)
	}
	if strings.Contains(err.Error(), wrongSecret) || strings.Contains(err.Error(), secret) {
		t.Fatalf("BADSIG error exposed a TSIG secret: %v", err)
	}
}

func TestRFC2136UnsignedUpdate(t *testing.T) {
	updates := make(chan *dns.Msg, 1)
	address := startRFC2136TestServer(t, nil, func(request *dns.Msg) {
		updates <- request.Copy()
	})
	provider := newRFC2136TestProvider(t, address, "", "")
	if err := provider.Present(context.Background(), "example.test", "token", "authorization-value"); err != nil {
		t.Fatalf("unsigned Present: %v", err)
	}
	request := <-updates
	if request.IsTsig() != nil {
		t.Fatal("unsigned update unexpectedly contains TSIG")
	}
	if request.Opcode != dns.OpcodeUpdate || len(request.Ns) != 2 {
		t.Fatalf("unsigned request opcode=%d update-records=%d, want DNS UPDATE with two records", request.Opcode, len(request.Ns))
	}
}

func startRFC2136TestServer(t *testing.T, tsigSecrets map[string]string, onUpdate func(*dns.Msg)) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for test DNS server: %v", err)
	}
	server := &dns.Server{
		PacketConn: packetConn,
		TsigSecret: tsigSecrets,
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction {
			return dns.MsgAccept
		},
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			if request.Opcode == dns.OpcodeUpdate && onUpdate != nil {
				onUpdate(request)
			}
			reply := new(dns.Msg)
			reply.SetReply(request)
			reply.Rcode = dns.RcodeSuccess
			if tsig := request.IsTsig(); tsig != nil && writer.TsigStatus() != nil {
				reply.Rcode = dns.RcodeNotAuth
				reply.SetTsig(tsig.Hdr.Name, tsig.Algorithm, tsig.Fudge, time.Now().Unix())
				reply.IsTsig().Error = dns.RcodeBadSig
			} else if tsig != nil {
				reply.SetTsig(tsig.Hdr.Name, tsig.Algorithm, tsig.Fudge, time.Now().Unix())
			}
			if request.Opcode == dns.OpcodeQuery && len(request.Question) > 0 {
				question := request.Question[0]
				if question.Qtype == dns.TypeSOA {
					reply.Authoritative = true
					reply.Answer = append(reply.Answer, &dns.SOA{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
						Ns:  "ns.example.test.", Mbox: "hostmaster.example.test.", Serial: 1, Refresh: 60, Retry: 60, Expire: 3600, Minttl: 60,
					})
				}
			}
			_ = writer.WriteMsg(reply)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return packetConn.LocalAddr().String()
}

type rfc2136TestProvider interface {
	Present(context.Context, string, string, string) error
	CleanUp(context.Context, string, string, string) error
}

func newRFC2136TestProvider(t *testing.T, address, key, secret string) rfc2136TestProvider {
	t.Helper()
	credentials := map[string]string{
		"DNSUPDATE_NAMESERVER":  address,
		"DNSUPDATE_ZONES":       "example.test",
		"DNSUPDATE_DNS_TIMEOUT": "2",
		"DNSUPDATE_TTL":         "120",
	}
	if key != "" || secret != "" {
		credentials["DNSUPDATE_TSIG_KEY"] = key
		credentials["DNSUPDATE_TSIG_SECRET"] = secret
		credentials["DNSUPDATE_TSIG_ALGORITHM"] = dns.HmacSHA256
	}
	keyB64, encrypted := encryptDNSCredentialsForTest(t, credentials)
	manager := NewSSLManager(SSLManagerConfig{
		EncryptionKey: keyB64,
		LetsEncrypt: LetsEncryptConfig{
			DNSProvider:             "rfc2136",
			DNSCredentialsEncrypted: encrypted,
		},
	})
	provider, err := manager.dnsProvider()
	if err != nil {
		t.Fatalf("construct RFC 2136 provider: %v", err)
	}
	return provider.(rfc2136TestProvider)
}

// --- writeFileAtomic ---

func TestWriteFileAtomic_CreatesFileWithContentAndPerms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fullchain.pem")

	if err := writeFileAtomic(path, []byte("cert data"), 0644); err != nil {
		t.Fatalf("writeFileAtomic() error = %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(got) != "cert data" {
		t.Errorf("content = %q, want %q", got, "cert data")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0644 {
		t.Errorf("perm = %v, want %v", info.Mode().Perm(), os.FileMode(0644))
	}

	// No leftover temp file should remain in the directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("expected exactly 1 file in dir, got %d", len(entries))
	}
}

func TestLoadRegistrationMigratesLegacyLegoAccount(t *testing.T) {
	dir := t.TempDir()
	manager := NewSSLManager(SSLManagerConfig{CertPath: dir})
	accountDir := manager.acmeDir()
	if err := os.MkdirAll(accountDir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"body":{"status":"valid","contact":["mailto:admin@example.test"]},"uri":"https://acme.example.test/acct/123"}`
	if err := os.WriteFile(filepath.Join(accountDir, "registration.json"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	registration := manager.loadRegistration()
	if registration == nil {
		t.Fatal("loadRegistration() returned nil for a valid legacy account")
	}
	if registration.Location != "https://acme.example.test/acct/123" {
		t.Errorf("Location = %q, want legacy account URI", registration.Location)
	}
	if registration.Status != "valid" || len(registration.Contact) != 1 || registration.Contact[0] != "mailto:admin@example.test" {
		t.Errorf("Account = %+v, want legacy account fields", registration.Account)
	}
}

func TestWriteFileAtomic_ReplacesExistingFileAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "privkey.pem")

	if err := os.WriteFile(path, []byte("old key"), 0600); err != nil {
		t.Fatalf("seed WriteFile() error = %v", err)
	}

	if err := writeFileAtomic(path, []byte("new key"), 0600); err != nil {
		t.Fatalf("writeFileAtomic() error = %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(got) != "new key" {
		t.Errorf("content = %q, want %q", got, "new key")
	}
}
