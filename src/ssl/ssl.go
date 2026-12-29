package ssl

import (
	"context"
	"crypto"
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
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"

	"github.com/apimgr/ipgaze/src/security"
	"github.com/apimgr/ipgaze/src/tor"
)

// dnsCredentialsInfo is the HKDF "info" string scoping DNS credential encryption,
// keeping it distinct from other uses of security.encryption_key.
const dnsCredentialsInfo = "dns_credentials"

// Config holds SSL/TLS configuration
type SSLManagerConfig struct {
	Enabled  bool
	CertPath string
	// CertFile and KeyFile are an explicit certificate override when both are set.
	CertFile string
	KeyFile  string
	// MinVersion selects TLS1.2 or TLS1.3; empty retains TLS1.2.
	MinVersion  string
	LetsEncrypt LetsEncryptConfig
	// EncryptionKey is the base64-encoded 32-byte AES-256-GCM key (security.encryption_key)
	// used to decrypt DNSCredentials at the point of use, per AI.md PART 11/PART 15.
	EncryptionKey string
	// OnDNSCertificateIssued is called after a DNS-01 certificate is successfully issued.
	OnDNSCertificateIssued func(issuedAt string)
	// HTTPChallengeListener borrows the server's pre-bound HTTP listener for HTTP-01.
	HTTPChallengeListener func() (net.Listener, func(), error)
	// TLSALPNChallengeListener borrows the server's pre-bound HTTPS listener for TLS-ALPN-01.
	TLSALPNChallengeListener func() (net.Listener, func(), error)
}

// LetsEncryptConfig holds Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled bool
	Email   string
	Staging bool
	// Challenge selects the ACME challenge type: "http-01" (default), "tls-alpn-01", or "dns-01".
	Challenge string
	// DNSProvider is the lego DNS provider name (e.g. "cloudflare", "route53", "digitalocean"),
	// used only when Challenge is "dns-01". See https://go-acme.github.io/lego/dns/ for the full list.
	DNSProvider string
	// DNSCredentials maps lego environment variable names to enc:v1 encrypted values.
	DNSCredentials map[string]string
	// DNSCredentialsEncrypted reads the legacy encrypted blob during migration only.
	DNSCredentialsEncrypted string
	// caDirURL overrides the ACME directory URL when set, bypassing the Staging/Production
	// selection below. Unexported: internal test seam only, never populated from config/CLI/env.
	caDirURL string
}

// Manager handles SSL/TLS certificates
type SSLManager struct {
	config          SSLManagerConfig
	challengeServer *ChallengeServer
	mu              sync.RWMutex
	domains         []string
}

// NewSSLManager creates a new SSL manager
func NewSSLManager(cfg SSLManagerConfig) *SSLManager {
	return &SSLManager{
		config:          cfg,
		challengeServer: NewChallengeServer(),
	}
}

// UpdateLetsEncryptConfig applies hot-reloaded ACME settings without changing
// the TLS listener settings, which require a process restart.
func (m *SSLManager) UpdateLetsEncryptConfig(cfg LetsEncryptConfig, encryptionKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	credentials := make(map[string]string, len(cfg.DNSCredentials))
	for name, value := range cfg.DNSCredentials {
		credentials[name] = value
	}
	cfg.DNSCredentials = credentials
	m.config.LetsEncrypt = cfg
	m.config.EncryptionKey = encryptionKey
}

// UpdateDomains replaces the host names used for automatic certificate lookup.
func (m *SSLManager) UpdateDomains(domains []string) {
	m.mu.Lock()
	m.domains = append([]string(nil), domains...)
	m.mu.Unlock()
}

// GetTLSConfig returns TLS configuration for the server.
// Certificate lookup follows the priority order from AI.md PART 15:
//  1. /etc/letsencrypt/live/domain/     (literal "domain" — certbot shared setup)
//  2. /etc/letsencrypt/live/{fqdn}/     (FQDN-named certbot directory)
//  3. {config_dir}/ssl/letsencrypt/{fqdn}/ (app-managed Let's Encrypt certs)
//  4. {config_dir}/ssl/local/{fqdn}/    (user-provided certs, no auto-renewal)
//  5. Request new cert via Let's Encrypt if enabled
func (m *SSLManager) GetTLSConfig(domains []string) (*tls.Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.config.Enabled {
		return nil, nil
	}
	m.domains = append([]string(nil), domains...)
	if (m.config.CertFile == "") != (m.config.KeyFile == "") {
		return nil, fmt.Errorf("both explicit TLS certificate and key paths must be configured")
	}
	if m.config.CertFile != "" {
		tlsCert, err := tls.LoadX509KeyPair(m.config.CertFile, m.config.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load configured TLS certificate: %w", err)
		}
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("failed to parse configured TLS certificate: %w", err)
		}
		fqdn := ""
		if len(domains) > 0 {
			fqdn = domains[0]
		}
		if err := validateCertForFQDN(leaf, fqdn); err != nil {
			return nil, fmt.Errorf("configured TLS certificate is not valid for %q: %w", fqdn, err)
		}
		return &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: m.minTLSVersion()}, nil
	}

	// Walk every candidate in priority order. A present but unusable certificate
	// must not hide a valid certificate at a lower-priority location.
	fqdn := ""
	if len(domains) > 0 {
		fqdn = domains[0]
	}
	tlsCert, certPath, certErr := m.loadValidCertificate(domains, fqdn)
	if certErr == nil {
		log.Printf("Using existing certificate: %s", certPath)
		return &tls.Config{
			Certificates:   []tls.Certificate{tlsCert},
			GetCertificate: m.getCertificateForCurrentDomains,
			MinVersion:     m.minTLSVersion(),
		}, nil
	}

	// No existing cert found — request via Let's Encrypt if enabled.
	if m.config.LetsEncrypt.Enabled {
		return m.getLetsEncryptTLSConfig(domains)
	}

	return nil, fmt.Errorf("no usable TLS certificate and Let's Encrypt not enabled: %w", certErr)
}

// getLetsEncryptTLSConfig runs the ACME issuance flow (via obtainLetsEncryptCert)
// and loads the resulting certificate. Certificates are stored under
// {config_dir}/ssl/letsencrypt/{fqdn}/ per AI.md PART 15 (priority-3 lookup path).
func (m *SSLManager) getLetsEncryptTLSConfig(domains []string) (*tls.Config, error) {
	certPath, keyPath, err := m.obtainLetsEncryptCert(domains)
	if err != nil {
		return nil, err
	}
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load issued certificate: %w", err)
	}
	return &tls.Config{
		Certificates:   []tls.Certificate{tlsCert},
		GetCertificate: m.getCertificateForCurrentDomains,
		MinVersion:     m.minTLSVersion(),
	}, nil
}

func (m *SSLManager) getCertificateForCurrentDomains(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	hostname := ""
	if hello != nil {
		hostname = hello.ServerName
	}
	if hostname == "" && len(m.domains) > 0 {
		hostname = m.domains[0]
	}
	cert, _, err := m.loadValidCertificate(m.domains, hostname)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse selected certificate: %w", err)
	}
	cert.Leaf = leaf
	return &cert, nil
}

func (m *SSLManager) minTLSVersion() uint16 {
	if m.config.MinVersion == "TLS1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// obtainLetsEncryptCert runs the ACME issuance flow via go-acme/lego, using the
// configured challenge type (http-01, tls-alpn-01, or dns-01) per AI.md PART 15,
// and writes the resulting certificate to {config_dir}/ssl/letsencrypt/{fqdn}/.
func (m *SSLManager) obtainLetsEncryptCert(domains []string) (certPath, keyPath string, err error) {
	return m.obtainLetsEncryptCertContext(context.Background(), domains)
}

func (m *SSLManager) obtainLetsEncryptCertContext(ctx context.Context, domains []string) (certPath, keyPath string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if len(domains) == 0 {
		return "", "", fmt.Errorf("no domains configured for Let's Encrypt")
	}

	accountKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		return "", "", err
	}

	user := &acmeUser{
		email:        m.config.LetsEncrypt.Email,
		registration: m.loadRegistration(),
		key:          accountKey,
	}

	legoCfg := lego.NewConfig(user)
	if err := tor.ApplyOutboundTransport(legoCfg.HTTPClient); err != nil {
		return "", "", fmt.Errorf("configure Tor for ACME client: %w", err)
	}
	switch {
	case m.config.LetsEncrypt.caDirURL != "":
		legoCfg.CADirURL = m.config.LetsEncrypt.caDirURL
	case m.config.LetsEncrypt.Staging:
		legoCfg.CADirURL = lego.DirectoryURLLetsEncryptStaging
	default:
		legoCfg.CADirURL = lego.DirectoryURLLetsEncrypt
	}

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return "", "", fmt.Errorf("lego client: %w", err)
	}

	if ParseChallenge(m.config.LetsEncrypt.Challenge) == "dns-01" {
		if err := m.ValidateDNSCredentials(); err != nil {
			return "", "", fmt.Errorf("dns-01 credential validation failed: %w", err)
		}
	}

	closeChallenge, err := m.setChallengeProvider(client)
	if err != nil {
		return "", "", err
	}
	defer closeChallenge()

	if user.registration == nil {
		reg, regErr := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if regErr != nil {
			return "", "", fmt.Errorf("acme registration: %w", regErr)
		}
		user.registration = reg
		if saveErr := m.saveRegistration(reg); saveErr != nil {
			log.Printf("SSL: failed to persist ACME registration: %v", saveErr)
		}
	}

	certs, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
		KeyType: certcrypto.EC256,
	})
	if err != nil {
		return "", "", fmt.Errorf("obtain certificate: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if ParseChallenge(m.config.LetsEncrypt.Challenge) == "dns-01" && m.config.OnDNSCertificateIssued != nil {
		m.config.OnDNSCertificateIssued(time.Now().UTC().Format(time.RFC3339))
	}

	outDir := filepath.Join(m.config.CertPath, "letsencrypt", domains[0])
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return "", "", fmt.Errorf("create cert dir: %w", err)
	}
	certPath = filepath.Join(outDir, "fullchain.pem")
	keyPath = filepath.Join(outDir, "privkey.pem")
	if err := writeFileAtomic(certPath, certs.Certificate, 0644); err != nil {
		return "", "", fmt.Errorf("write fullchain: %w", err)
	}
	if err := writeFileAtomic(keyPath, certs.PrivateKey, 0600); err != nil {
		return "", "", fmt.Errorf("write privkey: %w", err)
	}

	return certPath, keyPath, nil
}

// writeFileAtomic writes data to a temp file in the same directory as path,
// then renames it into place. This ensures a concurrent reader (e.g. the
// HTTPS server's certificate reload watcher) never observes a partially
// written fullchain.pem/privkey.pem, and a crash mid-write never leaves a
// truncated cert/key file live — only the old file or the new one, never a
// half-written one.
func writeFileAtomic(path string, data []byte, perm os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary certificate file: %w", err))
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// setChallengeProvider wires the configured challenge type into the lego client.
// HTTP-01 and TLS-ALPN-01 borrow the server's pre-bound listeners; they never
// open challenge-specific sockets.
func (m *SSLManager) setChallengeProvider(client *lego.Client) (func(), error) {
	switch ParseChallenge(m.config.LetsEncrypt.Challenge) {
	case "dns-01":
		provider, err := m.dnsProvider()
		if err != nil {
			return nil, err
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return nil, fmt.Errorf("dns-01 provider: %w", err)
		}
		return func() {}, nil

	case "tls-alpn-01":
		if m.config.TLSALPNChallengeListener == nil {
			return nil, fmt.Errorf("tls-alpn-01: server HTTPS listener is unavailable")
		}
		listener, releaseListener, err := m.config.TLSALPNChallengeListener()
		if err != nil {
			return nil, fmt.Errorf("tls-alpn-01: acquire server HTTPS listener: %w", err)
		}
		provider := newTLSALPNProvider()
		srv := &http.Server{TLSConfig: provider.tlsConfig()}
		go func() {
			_ = srv.ServeTLS(listener, "", "")
		}()
		if err := client.Challenge.SetTLSALPN01Provider(provider); err != nil {
			_ = srv.Close()
			releaseListener()
			return nil, fmt.Errorf("tls-alpn-01 provider: %w", err)
		}
		return func() {
			_ = srv.Close()
			releaseListener()
		}, nil

	default:
		if m.config.HTTPChallengeListener == nil {
			return nil, fmt.Errorf("http-01: server HTTP listener is unavailable")
		}
		listener, releaseListener, err := m.config.HTTPChallengeListener()
		if err != nil {
			return nil, fmt.Errorf("http-01: acquire server HTTP listener: %w", err)
		}
		srv := &http.Server{Handler: m.GetHTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))}
		go func() {
			_ = srv.Serve(listener)
		}()
		if err := client.Challenge.SetHTTP01Provider(newHTTP01Provider(m.challengeServer)); err != nil {
			_ = srv.Close()
			releaseListener()
			return nil, fmt.Errorf("http-01 provider: %w", err)
		}
		return func() {
			_ = srv.Close()
			releaseListener()
		}, nil
	}
}

// decryptDNSCredentials decrypts DNSCredentialsEncrypted at the point of use with
// security.encryption_key (AES-256-GCM via HKDF-SHA256), returning the
// plaintext provider credential map. The decrypted map must never be cached or
// persisted — callers use it immediately and let it fall out of scope.
func (m *SSLManager) decryptDNSCredentials() (map[string]string, error) {
	if len(m.config.LetsEncrypt.DNSCredentials) > 0 {
		keyText := strings.TrimSpace(m.config.EncryptionKey)
		key, err := base64.StdEncoding.DecodeString(keyText)
		if err != nil {
			return nil, fmt.Errorf("decode security.encryption_key: %w", err)
		}
		credentials := make(map[string]string, len(m.config.LetsEncrypt.DNSCredentials))
		for name, value := range m.config.LetsEncrypt.DNSCredentials {
			if !strings.HasPrefix(value, "enc:v1:") {
				return nil, fmt.Errorf("dns credential %s is not encrypted", name)
			}
			ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
			if err != nil {
				return nil, fmt.Errorf("decode dns credential %s: %w", name, err)
			}
			plaintext, err := security.DecryptWithSecret(key, ciphertext, "dns_credentials:"+name)
			if err != nil {
				return nil, fmt.Errorf("decrypt dns credential %s: %w", name, err)
			}
			credentials[name] = string(plaintext)
		}
		return credentials, nil
	}
	encrypted := strings.TrimSpace(m.config.LetsEncrypt.DNSCredentialsEncrypted)
	if encrypted == "" {
		return nil, fmt.Errorf("dns-01 challenge selected but no dns_credentials configured")
	}
	keyB64 := strings.TrimSpace(m.config.EncryptionKey)
	if keyB64 == "" {
		return nil, fmt.Errorf("security.encryption_key is not configured; cannot decrypt dns_credentials")
	}
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("decode security.encryption_key: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encrypted)
	if err != nil {
		return nil, fmt.Errorf("decode dns_credentials.credentials_encrypted: %w", err)
	}
	plaintext, err := security.DecryptWithSecret(key, ciphertext, dnsCredentialsInfo)
	if err != nil {
		return nil, fmt.Errorf("decrypt dns_credentials: %w", err)
	}
	var creds map[string]string
	if err := json.Unmarshal(plaintext, &creds); err != nil {
		return nil, fmt.Errorf("parse decrypted dns_credentials: %w", err)
	}
	return creds, nil
}

// ReencryptDNSCredentialsEncrypted decrypts encryptedB64 (security.encryption_key
// -encrypted DNS-01 provider credentials) with oldKey and re-encrypts the same
// plaintext under newKey, returning the new base64 ciphertext. Used by
// `--maintenance secret rotate encryption_key` (AI.md PART 11 "Secret Rotation")
// to re-encrypt at-rest data under the freshly rotated key. Returns ("", nil)
// if encryptedB64 is empty (nothing configured yet).
func ReencryptDNSCredentialsEncrypted(encryptedB64 string, oldKey, newKey []byte) (string, error) {
	encryptedB64 = strings.TrimSpace(encryptedB64)
	if encryptedB64 == "" {
		return "", nil
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encryptedB64)
	if err != nil {
		return "", fmt.Errorf("decode dns_credentials.credentials_encrypted: %w", err)
	}
	plaintext, err := security.DecryptWithSecret(oldKey, ciphertext, dnsCredentialsInfo)
	if err != nil {
		return "", fmt.Errorf("decrypt dns_credentials with previous key: %w", err)
	}
	sealed, err := security.EncryptWithSecret(newKey, plaintext, dnsCredentialsInfo)
	if err != nil {
		return "", fmt.Errorf("re-encrypt dns_credentials: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// ValidateDNSCredentials constructs the lego DNS-01 provider to catch malformed
// or missing fields without making network calls. Successful issuance records the
// server-written timestamp through OnDNSCertificateIssued.
func (m *SSLManager) ValidateDNSCredentials() error {
	if _, err := m.dnsProvider(); err != nil {
		return err
	}
	return nil
}

// dnsProvider builds a lego DNS-01 challenge provider from the configured
// provider name, decrypting DNSCredentialsEncrypted and injecting the result as
// environment variables per lego's per-provider configuration convention
// (e.g. CLOUDFLARE_API_TOKEN). This is the generic "all lego-supported providers"
// wiring — no per-provider Go code is needed beyond lego's own provider registry.
func (m *SSLManager) dnsProvider() (challenge.Provider, error) {
	name := strings.TrimSpace(m.config.LetsEncrypt.DNSProvider)
	if name == "" {
		return nil, fmt.Errorf("dns-01 challenge selected but no dns_provider configured")
	}
	if strings.EqualFold(name, "dnsupdate") {
		name = "rfc2136"
	}
	creds, err := m.decryptDNSCredentials()
	if err != nil {
		return nil, err
	}
	if name == "rfc2136" {
		creds, err = normalizeRFC2136Credentials(creds)
		if err != nil {
			return nil, err
		}
		delete(creds, "DNSUPDATE_TSIG_FILE")
		delete(creds, "RFC2136_TSIG_FILE")
		if !rfc2136UsesTSIG(creds) {
			rfc2136UnsignedWarning.Do(func() { log.Printf("rfc2136: unsigned update") })
		}
	}
	dnsProviderEnvMu.Lock()
	defer dnsProviderEnvMu.Unlock()
	previous := make(map[string]envValue, len(creds)+2)
	for _, key := range []string{"DNSUPDATE_TSIG_FILE", "RFC2136_TSIG_FILE"} {
		old, exists := os.LookupEnv(key)
		previous[key] = envValue{value: old, exists: exists}
		if err := os.Unsetenv(key); err != nil {
			restoreDNSProviderEnv(previous)
			return nil, fmt.Errorf("clear key-file path from dns provider environment")
		}
	}
	for key, value := range creds {
		old, exists := os.LookupEnv(key)
		previous[key] = envValue{value: old, exists: exists}
		if err := os.Setenv(key, value); err != nil {
			restoreDNSProviderEnv(previous)
			return nil, fmt.Errorf("set env %s for dns provider %s: %w", key, name, err)
		}
	}
	defer restoreDNSProviderEnv(previous)
	provider, err := dnsProviderConstructor(name)
	if err != nil {
		if name == "rfc2136" {
			return nil, fmt.Errorf("dns provider %q: invalid or missing RFC 2136 configuration (check DNSUPDATE_NAMESERVER and TSIG variable names)", name)
		}
		return nil, safeDNSProviderError(name, err, creds)
	}
	if name == "rfc2136" {
		provider = safeRFC2136Provider{Provider: provider}
	}
	return provider, nil
}

// safeDNSProviderError preserves only a provider variable name from lego's
// error text and never returns provider-controlled values or response bodies.
func safeDNSProviderError(provider string, cause error, credentials map[string]string) error {
	message := cause.Error()
	for _, match := range dnsCredentialVariablePattern.FindAllStringSubmatch(message, -1) {
		variable := match[1]
		isCredentialValue := false
		for _, value := range credentials {
			if value != "" && strings.EqualFold(variable, value) {
				isCredentialValue = true
				break
			}
		}
		if !isCredentialValue {
			return fmt.Errorf("dns provider %q: invalid or missing credential variable %s", provider, variable)
		}
	}
	return fmt.Errorf("dns provider %q: credential validation failed", provider)
}

var dnsCredentialVariablePattern = regexp.MustCompile(`(?i)(?:missing|invalid)[^A-Z0-9_]{0,64}([A-Z][A-Z0-9]*_[A-Z0-9_]+)`)

// normalizeRFC2136Credentials accepts both the current DNSUPDATE_ names and
// the legacy RFC2136_ names. Both spellings are installed because lego releases
// differ in which prefix their RFC 2136 provider reads.
func normalizeRFC2136Credentials(credentials map[string]string) (map[string]string, error) {
	normalized := make(map[string]string, len(credentials)*2)
	for name, value := range credentials {
		canonical := name
		if strings.HasPrefix(name, "RFC2136_") {
			canonical = "DNSUPDATE_" + strings.TrimPrefix(name, "RFC2136_")
		}
		if strings.HasPrefix(canonical, "DNSUPDATE_") {
			legacy := "RFC2136_" + strings.TrimPrefix(canonical, "DNSUPDATE_")
			if existing, ok := normalized[canonical]; ok && existing != value {
				return nil, fmt.Errorf("conflicting RFC 2136 credential aliases for %s", canonical)
			}
			if existing, ok := normalized[legacy]; ok && existing != value {
				return nil, fmt.Errorf("conflicting RFC 2136 credential aliases for %s", canonical)
			}
			normalized[canonical] = value
			normalized[legacy] = value
			continue
		}
		normalized[name] = value
	}
	if nameserver := strings.TrimSpace(normalized["DNSUPDATE_NAMESERVER"]); nameserver != "" {
		if _, _, err := net.SplitHostPort(nameserver); err != nil {
			if strings.HasPrefix(nameserver, "[") && strings.HasSuffix(nameserver, "]") {
				nameserver = net.JoinHostPort(strings.Trim(nameserver, "[]"), "53")
			} else if strings.Count(nameserver, ":") == 0 {
				nameserver = net.JoinHostPort(nameserver, "53")
			} else {
				return nil, fmt.Errorf("invalid DNSUPDATE_NAMESERVER address")
			}
			normalized["DNSUPDATE_NAMESERVER"] = nameserver
			normalized["RFC2136_NAMESERVER"] = nameserver
		}
	}
	return normalized, nil
}

// safeRFC2136Provider prevents DNS library errors from including request
// packet contents or TSIG secrets in the surfaced error text.
type safeRFC2136Provider struct{ challenge.Provider }

func (p safeRFC2136Provider) Present(ctx context.Context, domain, token, keyAuth string) error {
	if err := p.Provider.Present(ctx, domain, token, keyAuth); err != nil {
		return safeRFC2136Error(err)
	}
	return nil
}

func (p safeRFC2136Provider) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	if err := p.Provider.CleanUp(ctx, domain, token, keyAuth); err != nil {
		return safeRFC2136Error(err)
	}
	return nil
}

func safeRFC2136Error(err error) error {
	message := strings.ToUpper(err.Error())
	if strings.Contains(message, "BAD SIGNATURE") || strings.Contains(message, "BAD AUTHENTICATION") || strings.Contains(message, "TSIG: BAD") {
		return fmt.Errorf("rfc2136: DNS update failed: BADSIG")
	}
	for _, code := range []string{"BADSIG", "BADKEY", "BADTIME", "REFUSED", "NOTAUTH", "NOTZONE", "TIMEOUT"} {
		if strings.Contains(message, code) {
			return fmt.Errorf("rfc2136: DNS update failed: %s", code)
		}
	}
	return fmt.Errorf("rfc2136: DNS update failed")
}

var dnsProviderEnvMu sync.Mutex
var rfc2136UnsignedWarning sync.Once
var dnsProviderConstructor = dns.NewDNSChallengeProviderByName

func rfc2136UsesTSIG(credentials map[string]string) bool {
	if credentials["DNSUPDATE_TSIG_KEY"] != "" && credentials["DNSUPDATE_TSIG_SECRET"] != "" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(credentials["DNSUPDATE_TSIG_ALGORITHM"]), "gss-tsig.") &&
		(credentials["DNSUPDATE_TSIG_GSS_PASSWORD"] != "" || credentials["DNSUPDATE_TSIG_GSS_KEYTAB_FILE"] != "")
}

type envValue struct {
	value  string
	exists bool
}

func restoreDNSProviderEnv(previous map[string]envValue) {
	for key, old := range previous {
		if old.exists {
			_ = os.Setenv(key, old.value)
		} else {
			_ = os.Unsetenv(key)
		}
	}
}

// acmeDir returns {config_dir}/ssl/letsencrypt/account/, where the ACME
// account private key and registration resource are persisted so the same
// account is reused across renewals instead of re-registering every time.
func (m *SSLManager) acmeDir() string {
	return filepath.Join(m.config.CertPath, "letsencrypt", "account")
}

// loadOrCreateAccountKey loads the persisted ACME account key, generating and
// persisting a new ECDSA P-256 key on first use.
func (m *SSLManager) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	dir := m.acmeDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("acme account dir: %w", err)
	}

	keyPath := filepath.Join(dir, "account.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		if block, _ := pem.Decode(data); block != nil {
			if key, parseErr := x509.ParseECPrivateKey(block.Bytes); parseErr == nil {
				return key, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate acme account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal acme account key: %w", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return nil, fmt.Errorf("write acme account key: %w", err)
	}
	return key, nil
}

// loadRegistration loads a persisted ACME registration resource, if any.
func (m *SSLManager) loadRegistration() *acme.ExtendedAccount {
	data, err := os.ReadFile(filepath.Join(m.acmeDir(), "registration.json"))
	if err != nil {
		return nil
	}
	var reg acme.ExtendedAccount
	if err := json.Unmarshal(data, &reg); err != nil {
		return nil
	}
	if reg.Location != "" {
		return &reg
	}
	var legacy struct {
		Body acme.Account `json:"body"`
		URI  string       `json:"uri"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil || legacy.URI == "" {
		return nil
	}
	return &acme.ExtendedAccount{Account: legacy.Body, Location: legacy.URI}
}

// saveRegistration persists the ACME registration resource for reuse across renewals.
func (m *SSLManager) saveRegistration(reg *acme.ExtendedAccount) error {
	data, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal acme registration: %w", err)
	}
	return os.WriteFile(filepath.Join(m.acmeDir(), "registration.json"), data, 0600)
}

// acmeUser implements lego's registration.User interface.
type acmeUser struct {
	email        string
	registration *acme.ExtendedAccount
	key          crypto.Signer
}

func (u *acmeUser) GetEmail() string                       { return u.email }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.key }

// http01Provider adapts ChallengeServer to lego's challenge.Provider interface.
type http01Provider struct {
	cs *ChallengeServer
}

func newHTTP01Provider(cs *ChallengeServer) *http01Provider {
	return &http01Provider{cs: cs}
}

func (p *http01Provider) Present(_ context.Context, _, token, keyAuth string) error {
	p.cs.SetToken(token, keyAuth)
	return nil
}

func (p *http01Provider) CleanUp(_ context.Context, _, token, _ string) error {
	p.cs.ClearToken(token)
	return nil
}

// tlsALPNProvider adapts lego's tlsalpn01 challenge cert generation to the
// challenge.Provider interface, serving the validation cert via a temporary
// TLS listener on :443 during certificate issuance.
type tlsALPNProvider struct {
	mu    sync.RWMutex
	certs map[string]*tls.Certificate
}

func newTLSALPNProvider() *tlsALPNProvider {
	return &tlsALPNProvider{certs: make(map[string]*tls.Certificate)}
}

func (p *tlsALPNProvider) Present(_ context.Context, domain, _, keyAuth string) error {
	cert, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		return fmt.Errorf("tls-alpn-01: build challenge cert: %w", err)
	}
	p.mu.Lock()
	p.certs[domain] = cert
	p.mu.Unlock()
	return nil
}

func (p *tlsALPNProvider) CleanUp(_ context.Context, domain, _, _ string) error {
	p.mu.Lock()
	delete(p.certs, domain)
	p.mu.Unlock()
	return nil
}

func (p *tlsALPNProvider) tlsConfig() *tls.Config {
	return &tls.Config{
		NextProtos: []string{tlsalpn01.ACMETLS1Protocol},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			p.mu.RLock()
			defer p.mu.RUnlock()
			cert, ok := p.certs[hello.ServerName]
			if !ok {
				return nil, fmt.Errorf("no tls-alpn-01 challenge certificate for %s", hello.ServerName)
			}
			return cert, nil
		},
	}
}

// GetHTTPHandler returns an HTTP handler that serves ACME HTTP-01 challenge
// responses (if any are pending), falling back to fallback otherwise.
func (m *SSLManager) GetHTTPHandler(fallback http.Handler, redirect ...func(http.ResponseWriter, *http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.challengeServer.ServeHTTP(w, r) {
			return
		}
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			fallback.ServeHTTP(w, r)
			return
		}
		if len(redirect) > 0 && redirect[0] != nil && redirect[0](w, r) {
			return
		}
		fallback.ServeHTTP(w, r)
	})
}

// validateCertForFQDN enforces the two content-level checks from AI.md
// PART 15 "Certificate Validation" that mere file existence cannot satisfy:
// the certificate must not be expired, and its CN or SAN must match the
// configured FQDN. An empty fqdn (no configured host) skips the hostname
// check since there is nothing to match against.
func validateCertForFQDN(cert *x509.Certificate, fqdn string) error {
	now := time.Now()
	if now.After(cert.NotAfter) {
		return fmt.Errorf("certificate expired at %s", cert.NotAfter.Format(time.RFC3339))
	}
	if fqdn == "" {
		return nil
	}
	if err := cert.VerifyHostname(fqdn); err == nil {
		return nil
	}
	if cert.Subject.CommonName == fqdn {
		return nil
	}
	return fmt.Errorf("certificate CN/SAN does not match %s", fqdn)
}

// findCertByPriority checks all 4 certificate locations in the priority order
// defined by AI.md PART 15 "Certificate Lookup Order":
//  1. /etc/letsencrypt/live/domain/       (literal "domain" — certbot shared setup)
//  2. /etc/letsencrypt/live/{fqdn}/       (FQDN-named certbot directory)
//  3. {config_dir}/ssl/letsencrypt/{fqdn}/ (app-managed LE; fullchain.pem + privkey.pem)
//  4. {config_dir}/ssl/local/{fqdn}/      (user-provided; cert.pem + key.pem)
func (m *SSLManager) findCertByPriority(domains []string) (certPath, keyPath string) {
	// Priority 1: /etc/letsencrypt/live/domain/ (literal "domain" directory).
	cert := "/etc/letsencrypt/live/domain/fullchain.pem"
	key := "/etc/letsencrypt/live/domain/privkey.pem"
	if fileExists(cert) && fileExists(key) {
		return cert, key
	}

	// Priority 2: /etc/letsencrypt/live/{fqdn}/ for each domain.
	for _, domain := range domains {
		cert = filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem")
		key = filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem")
		if fileExists(cert) && fileExists(key) {
			return cert, key
		}
	}

	// Priority 3: {config_dir}/ssl/letsencrypt/{fqdn}/ (app-managed LE certs).
	if m.config.CertPath != "" {
		for _, domain := range domains {
			cert = filepath.Join(m.config.CertPath, "letsencrypt", domain, "fullchain.pem")
			key = filepath.Join(m.config.CertPath, "letsencrypt", domain, "privkey.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
		}
	}

	// Priority 4: {config_dir}/ssl/local/{fqdn}/ (user-provided certs, no auto-renewal).
	if m.config.CertPath != "" {
		for _, domain := range domains {
			cert = filepath.Join(m.config.CertPath, "local", domain, "cert.pem")
			key = filepath.Join(m.config.CertPath, "local", domain, "key.pem")
			if fileExists(cert) && fileExists(key) {
				return cert, key
			}
		}
	}

	return "", ""
}

type certificatePaths struct {
	cert string
	key  string
}

func (m *SSLManager) certificateCandidates(domains []string) []certificatePaths {
	candidates := []certificatePaths{{
		cert: "/etc/letsencrypt/live/domain/fullchain.pem",
		key:  "/etc/letsencrypt/live/domain/privkey.pem",
	}}
	for _, domain := range domains {
		candidates = append(candidates, certificatePaths{
			cert: filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"),
			key:  filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem"),
		})
	}
	if m.config.CertPath != "" {
		for _, domain := range domains {
			candidates = append(candidates, certificatePaths{
				cert: filepath.Join(m.config.CertPath, "letsencrypt", domain, "fullchain.pem"),
				key:  filepath.Join(m.config.CertPath, "letsencrypt", domain, "privkey.pem"),
			})
		}
		for _, domain := range domains {
			candidates = append(candidates, certificatePaths{
				cert: filepath.Join(m.config.CertPath, "local", domain, "cert.pem"),
				key:  filepath.Join(m.config.CertPath, "local", domain, "key.pem"),
			})
		}
	}
	return candidates
}

func (m *SSLManager) loadValidCertificate(domains []string, fqdn string) (tls.Certificate, string, error) {
	candidates := m.certificateCandidates(domains)
	checked := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		checked = append(checked, candidate.cert, candidate.key)
		if !fileExists(candidate.cert) || !fileExists(candidate.key) {
			continue
		}
		cert, err := tls.LoadX509KeyPair(candidate.cert, candidate.key)
		if err != nil {
			log.Printf("Ignoring certificate at %s: %v", candidate.cert, err)
			continue
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			log.Printf("Ignoring certificate at %s: %v", candidate.cert, err)
			continue
		}
		if err := validateCertForFQDN(leaf, fqdn); err != nil {
			log.Printf("Ignoring certificate at %s: %v", candidate.cert, err)
			continue
		}
		return cert, candidate.cert, nil
	}
	return tls.Certificate{}, "", fmt.Errorf("no valid certificate for %q; checked %s", fqdn, strings.Join(checked, ", "))
}

// ChallengeServer handles ACME HTTP-01 challenges
type ChallengeServer struct {
	tokens map[string]string
	mu     sync.RWMutex
}

// NewChallengeServer creates a challenge server
func NewChallengeServer() *ChallengeServer {
	return &ChallengeServer{
		tokens: make(map[string]string),
	}
}

// SetToken sets a challenge token
func (cs *ChallengeServer) SetToken(token, auth string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.tokens[token] = auth
}

// ClearToken removes a challenge token
func (cs *ChallengeServer) ClearToken(token string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.tokens, token)
}

// ServeHTTP handles ACME challenge requests
func (cs *ChallengeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		return false
	}

	token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
	cs.mu.RLock()
	auth, ok := cs.tokens[token]
	cs.mu.RUnlock()

	if !ok {
		http.NotFound(w, r)
		return true
	}

	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(auth))
	return true
}

// ParseChallenge parses challenge type from string
func ParseChallenge(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "http-01", "http01", "http":
		return "http-01"
	case "tls-alpn-01", "tlsalpn01", "tls-alpn", "tls":
		return "tls-alpn-01"
	case "dns-01", "dns01", "dns":
		return "dns-01"
	default:
		return "http-01"
	}
}

// CertExpiry reads the currently active certificate (via the same priority
// lookup RenewIfExpiring uses) and returns its subject FQDN and NotAfter
// time. Callers use this after RenewIfExpiring to tell whether the on-disk
// certificate is still within the expiry window (renewal didn't happen —
// e.g. Let's Encrypt disabled or a priority-4 local cert) or now expires
// further out (an actual renewal took place), per AI.md PART 17's
// ssl_expiring/ssl_renewed notifications. ok is false when no cert exists yet.
func (m *SSLManager) CertExpiry(domains []string) (fqdn string, notAfter time.Time, ok bool) {
	certPath, _ := m.findCertByPriority(domains)
	if certPath == "" {
		return "", time.Time{}, false
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", time.Time{}, false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", time.Time{}, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, false
	}
	subject := cert.Subject.CommonName
	if len(cert.DNSNames) > 0 {
		subject = cert.DNSNames[0]
	}
	return subject, cert.NotAfter, true
}

// RenewIfExpiring checks certificate expiry and renews if within daysBeforeExpiry days.
// It is a no-op if no certificate has been provisioned yet.
func (m *SSLManager) RenewIfExpiring(domains []string, daysBeforeExpiry int) error {
	return m.RenewIfExpiringContext(context.Background(), domains, daysBeforeExpiry)
}

// RenewIfExpiringContext checks expiry and renews app-managed certificates
// while honoring the scheduled run's cancellation context.
func (m *SSLManager) RenewIfExpiringContext(ctx context.Context, domains []string, daysBeforeExpiry int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	certPath, _ := m.findCertByPriority(domains)
	if certPath == "" {
		return nil
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if time.Until(cert.NotAfter) > time.Duration(daysBeforeExpiry)*24*time.Hour {
		return nil
	}

	// The certificate is within the renewal window. Per AI.md PART 15's
	// certificate-ownership table, the app auto-renews ONLY certificates it
	// manages under {config_dir}/ssl/letsencrypt/{fqdn}/. Certbot-managed
	// (/etc/letsencrypt/live/**) and user-managed ({config_dir}/ssl/local/**)
	// certificates are renewed out-of-band and must never be reissued here.
	appManagedPrefix := filepath.Join(m.config.CertPath, "letsencrypt") + string(os.PathSeparator)
	if !m.config.LetsEncrypt.Enabled || !strings.HasPrefix(certPath, appManagedPrefix) {
		return nil
	}

	// Force a fresh ACME issuance. GetTLSConfig cannot renew here: it calls
	// findCertByPriority, which still finds the existing (near-expiry) file on
	// disk and short-circuits to reloading it, so it would never re-obtain
	// while the old cert is present. Call obtainLetsEncryptCert directly to
	// overwrite the app-managed cert in place with a freshly issued one.
	for !m.mu.TryLock() {
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	defer m.mu.Unlock()
	renewCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if _, _, err := m.obtainLetsEncryptCertContext(renewCtx, domains); err != nil {
		return fmt.Errorf("renew app-managed certificate for %v: %w", domains, err)
	}
	return nil
}

// IssueCertificate requests a managed certificate for an updated domain set.
// It is used after a live domains configuration change, not for external certs.
func (m *SSLManager) IssueCertificate(previousDomains, domains []string) error {
	return m.IssueCertificateContext(context.Background(), previousDomains, domains)
}

// IssueCertificateContext requests a managed certificate while honoring the
// caller's cancellation context.
func (m *SSLManager) IssueCertificateContext(ctx context.Context, previousDomains, domains []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for !m.mu.TryLock() {
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	defer m.mu.Unlock()
	if !m.config.Enabled || !m.config.LetsEncrypt.Enabled || m.config.CertFile != "" || len(domains) == 0 {
		return nil
	}
	previousCert, _ := m.findCertByPriority(previousDomains)
	managedPrefix := filepath.Join(m.config.CertPath, "letsencrypt") + string(os.PathSeparator)
	if previousCert == "" || !strings.HasPrefix(previousCert, managedPrefix) {
		return nil
	}
	issueCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	if _, _, err := m.obtainLetsEncryptCertContext(issueCtx, domains); err != nil {
		return fmt.Errorf("issue managed certificate for %v: %w", domains, err)
	}
	return nil
}

// GenerateSelfSignedTLSConfig generates an in-memory ECDSA P-256 self-signed
// certificate for development/local mode per AI.md PART 15.
// The cert is valid for 1 year and covers the provided hostnames + localhost + 127.0.0.1.
func GenerateSelfSignedTLSConfig(hosts []string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("self-signed: generate key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("self-signed: serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"ipgaze (self-signed)"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Always include localhost and 127.0.0.1 for local dev
	tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))

	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" && h != "localhost" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("self-signed: create cert: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("self-signed: marshal key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})

	tlsCert, err := tls.X509KeyPair(certPEM, privPEM)
	if err != nil {
		return nil, fmt.Errorf("self-signed: load pair: %w", err)
	}

	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
