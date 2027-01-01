// Package api provides the HTTP client for the ipgaze API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/ipgaze/src/common/urlutil"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
)

const defaultTimeout = 10 * time.Second

var apiVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// VersionedAPIPath returns a safe API path using the discovered version.
// Invalid or missing values fall back to the compiled default.
func VersionedAPIPath(version, route string) string {
	switch version {
	case "autodiscover", "graphql", "healthz", "mcp", "metrics", "swagger":
		version = ""
	}
	if !apiVersionPattern.MatchString(version) {
		version = "v1"
	}
	route = strings.Trim(route, "/")
	if route == "" {
		return "/api/" + version
	}
	return "/api/" + version + "/" + route
}

// APIResponse is the canonical JSON response envelope used by the server.
type APIResponse struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
	Message string          `json:"message,omitempty"`
	Details map[string]any  `json:"details,omitempty"`
}

// ParseAPIResponse parses the canonical JSON response envelope.
func ParseAPIResponse(body []byte) (*APIResponse, error) {
	var response APIResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// ConnectionError reports a transport-level failure: the server could not be
// reached at all (DNS, TCP, TLS or timeout). Callers map it to exit code 69.
type ConnectionError struct {
	URL string
	Err error
}

// Error implements the error interface.
func (e *ConnectionError) Error() string {
	return fmt.Sprintf("cannot connect to server at %s: %v", e.URL, e.Err)
}

// Unwrap exposes the underlying transport error.
func (e *ConnectionError) Unwrap() error { return e.Err }

// APIError reports a non-2xx HTTP response and carries the status code so the
// caller can map it to the right exit code (401 authentication, 404 not found).
type APIError struct {
	StatusCode int
	URL        string
	Body       string
}

// ResponseMessage returns the API's localized message field when Body is a
// standard JSON response envelope.
func (e *APIError) ResponseMessage() string {
	if e == nil {
		return ""
	}
	var response struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(e.Body), &response); err != nil {
		return ""
	}
	return strings.TrimSpace(response.Message)
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("server error %d", e.StatusCode)
	}
	return fmt.Sprintf("server error %d: %s", e.StatusCode, e.Body)
}

// IsUnauthorized reports whether err is an APIError with a 401 or 403 status.
func IsUnauthorized(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
}

// IsNotFound reports whether err is an APIError with a 404 status.
func IsNotFound(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound
}

// IsInvalidData reports whether err is an APIError for invalid request data.
func IsInvalidData(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusUnprocessableEntity
}

// IsConnectionError reports whether err is a transport-level failure.
func IsConnectionError(err error) bool {
	var connErr *ConnectionError
	return errors.As(err, &connErr)
}

// FieldNames lists every field the server exposes at /{ip}/{field} and at the
// caller's own /{field} routes, in the hyphenated spelling the --field flag
// accepts.
var FieldNames = []string{
	"ip", "ip-decimal", "country", "country-iso", "region-name", "region-code",
	"city", "zip-code", "time-zone", "asn", "asn-org", "hostname",
	"latitude", "longitude",
}

// normalizeFieldName converts the hyphenated --field spelling to the
// underscore spelling the server's /{ip}/{field} route expects.
func normalizeFieldName(field string) string {
	return strings.ReplaceAll(field, "-", "_")
}

// APIClient is an HTTP client for the ipgaze API.
type APIClient struct {
	baseURL         string
	token           string
	userAgent       string
	lang            string
	httpClient      *http.Client
	retry           retryPolicy
	tokenMu         sync.RWMutex
	cacheMu         sync.RWMutex
	cache           *responseCache
	cacheGeneration uint64
}

// NewAPIClient creates a new APIClient for the given base URL. Optional
// identity values override the default user agent and set the output language.
func NewAPIClient(baseURL, token string, identity ...string) *APIClient {
	userAgent := commonversion.GetUserAgent()
	lang := "en"
	if len(identity) > 0 {
		userAgent = identity[0]
	}
	if len(identity) > 1 && strings.TrimSpace(identity[1]) != "" {
		lang = identity[1]
	}
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	return &APIClient{
		baseURL:   baseURL,
		token:     token,
		userAgent: userAgent,
		lang:      lang,
		httpClient: &http.Client{
			Timeout: defaultTimeout,
		},
		retry: retryPolicy{attempts: defaultRetryAttempts, delay: defaultRetryDelay},
	}
}

// SetBearerToken replaces the bearer credential used by subsequent requests.
func (c *APIClient) SetBearerToken(token string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.token = token
}

func (c *APIClient) bearerToken() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

// SetTimeout overrides the HTTP request timeout with the resolved
// server.timeout config value (AI.md PART 32 cli.yml server section).
func (c *APIClient) SetTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	c.httpClient.Timeout = d
}

// ConfigureCache enables the user-private disk cache for successful GET responses.
func (c *APIClient) ConfigureCache(enabled bool, dir string, ttl time.Duration, maxSize int64) {
	if !enabled || dir == "" || ttl <= 0 || maxSize <= 0 {
		c.cacheMu.Lock()
		c.cache = nil
		c.cacheGeneration++
		c.cacheMu.Unlock()
		return
	}
	c.cacheMu.Lock()
	c.cache = &responseCache{dir: dir, ttl: ttl, maxSize: maxSize}
	c.cacheGeneration++
	c.cacheMu.Unlock()
}

// IPResponse represents the server's IP lookup response.
type IPResponse struct {
	IP                 string  `json:"ip"`
	IPDecimal          uint64  `json:"ip_decimal,omitempty"`
	Country            string  `json:"country,omitempty"`
	CountryISO         string  `json:"country_iso,omitempty"`
	CountryEU          *bool   `json:"country_eu,omitempty"`
	City               string  `json:"city,omitempty"`
	RegionName         string  `json:"region_name,omitempty"`
	RegionCode         string  `json:"region_code,omitempty"`
	PostalCode         string  `json:"zip_code,omitempty"`
	Latitude           float64 `json:"latitude,omitempty"`
	Longitude          float64 `json:"longitude,omitempty"`
	Timezone           string  `json:"time_zone,omitempty"`
	ASN                string  `json:"asn,omitempty"`
	ASNOrg             string  `json:"asn_org,omitempty"`
	Hostname           string  `json:"hostname,omitempty"`
	IsVPN              *bool   `json:"is_vpn,omitempty"`
	IsProxy            *bool   `json:"is_proxy,omitempty"`
	IsTor              *bool   `json:"is_tor,omitempty"`
	IsTorHiddenService *bool   `json:"is_tor_hidden_service,omitempty"`
}

// PortCheckResponse is the result of checking TCP reachability to the caller's IP.
type PortCheckResponse struct {
	IP        string `json:"ip"`
	Port      uint64 `json:"port"`
	Reachable bool   `json:"reachable"`
}

// OwnerTokenScopeRead and OwnerTokenScopeReadWrite are the supported linked-token scopes.
const (
	OwnerTokenScopeRead      = "read"
	OwnerTokenScopeReadWrite = "read-write"
)

// OwnerToken describes masked metadata returned by the token management API.
type OwnerToken struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Name       string  `json:"name,omitempty"`
	Scope      string  `json:"scope"`
	Masked     string  `json:"token_masked"`
	Status     string  `json:"status"`
	CreatedAt  *string `json:"created_at"`
	LastUsedAt *string `json:"last_used_at"`
	ExpiresAt  *string `json:"expires_at"`
}

// OwnerTokenList is the primary and linked token inventory for one owner.
type OwnerTokenList struct {
	Primary   *OwnerToken  `json:"primary"`
	Linked    []OwnerToken `json:"linked"`
	MaxLinked int          `json:"max_linked"`
}

// LinkedTokenCreateRequest contains the fields accepted by the linked-token API.
type LinkedTokenCreateRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope,omitempty"`
	Expires   string `json:"expires,omitempty"`
	ExpiresOn string `json:"expires_on,omitempty"`
}

// LinkedTokenCreateResponse contains the one-time linked token value.
type LinkedTokenCreateResponse struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Scope     string  `json:"scope"`
	Token     string  `json:"linked_token"`
	ExpiresAt *string `json:"expires_at"`
}

// OwnerTokenRevokeResponse reports the token and resource counts removed with an owner.
type OwnerTokenRevokeResponse struct {
	Tokens    int64 `json:"tokens"`
	Resources int64 `json:"resources"`
}

// IssueOwnerToken creates the caller's primary owner token without credentials.
func (c *APIClient) IssueOwnerToken(ctx context.Context) (string, error) {
	var response struct {
		OwnerToken string `json:"owner_token"`
	}
	if err := c.doTokenJSONRequest(ctx, http.MethodPost, "server/preferences/tokens/primary", nil, &response); err != nil {
		return "", err
	}
	if response.OwnerToken == "" {
		return "", errors.New("server returned an empty owner token")
	}
	return response.OwnerToken, nil
}

// ListOwnerTokens returns masked metadata for the primary and linked tokens.
func (c *APIClient) ListOwnerTokens(ctx context.Context) (*OwnerTokenList, error) {
	var response OwnerTokenList
	if err := c.doTokenJSONRequest(ctx, http.MethodGet, "server/preferences/tokens", nil, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// CreateLinkedToken creates a scoped token for one external client.
func (c *APIClient) CreateLinkedToken(ctx context.Context, input LinkedTokenCreateRequest) (*LinkedTokenCreateResponse, error) {
	var response LinkedTokenCreateResponse
	if err := c.doTokenJSONRequest(ctx, http.MethodPost, "server/preferences/tokens", input, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// PrimaryTokenAction reveals or rotates the authenticated primary owner token.
func (c *APIClient) PrimaryTokenAction(ctx context.Context, action string) (string, error) {
	if action != "reveal" && action != "rotate" {
		return "", fmt.Errorf("unsupported primary token action %q", action)
	}
	var response struct {
		OwnerToken string `json:"owner_token"`
	}
	if err := c.doTokenJSONRequest(ctx, http.MethodPost, "server/preferences/tokens/primary/"+action, nil, &response); err != nil {
		return "", err
	}
	return response.OwnerToken, nil
}

// RevokePrimaryToken revokes the primary owner and all its linked tokens/resources.
func (c *APIClient) RevokePrimaryToken(ctx context.Context, confirmation string) (*OwnerTokenRevokeResponse, error) {
	var response OwnerTokenRevokeResponse
	if err := c.doTokenJSONRequest(ctx, http.MethodDelete, "server/preferences/tokens/primary", map[string]string{"confirm": confirmation}, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// RevealLinkedToken reveals the current value of one linked token.
func (c *APIClient) RevealLinkedToken(ctx context.Context, id string) (string, error) {
	return c.linkedTokenSecretAction(ctx, id, "reveal")
}

// RotateLinkedToken replaces one linked token and returns its new value.
func (c *APIClient) RotateLinkedToken(ctx context.Context, id string) (string, error) {
	return c.linkedTokenSecretAction(ctx, id, "rotate")
}

func (c *APIClient) linkedTokenSecretAction(ctx context.Context, id, action string) (string, error) {
	if err := validateTokenID(id); err != nil {
		return "", err
	}
	var response struct {
		LinkedToken string `json:"linked_token"`
	}
	path := "server/preferences/tokens/" + urlutil.EncodePathSegment(id) + "/" + action
	if err := c.doTokenJSONRequest(ctx, http.MethodPost, path, nil, &response); err != nil {
		return "", err
	}
	return response.LinkedToken, nil
}

// UpdateLinkedToken changes the name and expiry of one linked token.
func (c *APIClient) UpdateLinkedToken(ctx context.Context, id string, input LinkedTokenCreateRequest) (*OwnerToken, error) {
	if err := validateTokenID(id); err != nil {
		return nil, err
	}
	var response OwnerToken
	path := "server/preferences/tokens/" + urlutil.EncodePathSegment(id)
	if err := c.doTokenJSONRequest(ctx, http.MethodPatch, path, input, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// RevokeLinkedToken revokes one linked token by its public ID.
func (c *APIClient) RevokeLinkedToken(ctx context.Context, id string) error {
	if err := validateTokenID(id); err != nil {
		return err
	}
	return c.doTokenJSONRequest(ctx, http.MethodDelete, "server/preferences/tokens/"+urlutil.EncodePathSegment(id), nil, nil)
}

func validateTokenID(id string) error {
	if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "/\\") {
		return errors.New("a valid linked token ID is required")
	}
	return nil
}

func (c *APIClient) doTokenJSONRequest(ctx context.Context, method, route string, input any, output any) error {
	discovery, err := c.Autodiscover(ctx)
	if err != nil {
		return err
	}
	path := VersionedAPIPath(discovery.APIVersion, route)
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode token request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	requestURL := c.baseURL + path
	request, err := http.NewRequestWithContext(ctx, method, requestURL, body)
	if err != nil {
		return fmt.Errorf("create token request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.userAgent != "" {
		request.Header.Set("User-Agent", c.userAgent)
	}
	if c.lang != "" {
		request.Header.Set("Accept-Language", c.lang)
	}
	token := c.bearerToken()
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.doWithRetry(ctx, request, method == http.MethodGet)
	if err != nil {
		return &ConnectionError{URL: requestURL, Err: err}
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read token response: %w", err)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return &APIError{StatusCode: response.StatusCode, URL: requestURL, Body: strings.TrimSpace(string(data))}
	}
	var envelope struct {
		OK      bool            `json:"ok"`
		Data    json.RawMessage `json:"data"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("decode token response envelope: %w", err)
	}
	if !envelope.OK {
		if envelope.Message != "" {
			return errors.New(envelope.Message)
		}
		return errors.New("server returned an unsuccessful token response")
	}
	if method != http.MethodGet && method != http.MethodHead {
		c.invalidateCacheForToken(token)
	}
	if output == nil {
		return nil
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return errors.New("server returned an empty token response")
	}
	if err := json.Unmarshal(envelope.Data, output); err != nil {
		return fmt.Errorf("decode token response data: %w", err)
	}
	return nil
}

// CheckPort asks the server to check whether its caller's TCP port is reachable.
func (c *APIClient) CheckPort(ctx context.Context, port uint64) (*PortCheckResponse, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}
	discovery, err := c.Autodiscover(ctx)
	if err != nil {
		return nil, err
	}
	apiVersion := discovery.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	path := VersionedAPIPath(apiVersion, "port/"+strconv.FormatUint(port, 10))
	body, err := c.doAPIRequest(ctx, path, "application/json")
	if err != nil {
		return nil, err
	}
	envelope, err := ParseAPIResponse(body)
	if err != nil {
		return nil, fmt.Errorf("decode port check response: %w", err)
	}
	if !envelope.OK || len(envelope.Data) == 0 {
		if envelope.Message != "" {
			return nil, errors.New(envelope.Message)
		}
		return nil, errors.New("server returned an invalid port check response")
	}
	var response PortCheckResponse
	if err := json.Unmarshal(envelope.Data, &response); err != nil {
		return nil, fmt.Errorf("decode port check data: %w", err)
	}
	return &response, nil
}

// getMyIP returns the caller's IP address as a plain string.
func (c *APIClient) getMyIP(ctx context.Context) (string, error) {
	body, err := c.doAPIRequest(ctx, "/ip", "text/plain")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// GetMyIPJSON returns the full IP lookup response for the caller's IP.
func (c *APIClient) GetMyIPJSON(ctx context.Context) (*IPResponse, error) {
	body, err := c.doAPIRequest(ctx, "/json", "application/json")
	if err != nil {
		return nil, err
	}
	var resp IPResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &resp, nil
}

// GetIPJSON returns the full IP lookup response for the given IP address.
func (c *APIClient) GetIPJSON(ctx context.Context, ip string) (*IPResponse, error) {
	path := "/" + urlutil.EncodePathSegment(ip) + "/json"
	body, err := c.doAPIRequest(ctx, path, "application/json")
	if err != nil {
		return nil, err
	}
	var resp IPResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &resp, nil
}

// GetField returns a single field for the caller's own IP (e.g., "country",
// "city") from the server's /{field} routes.
func (c *APIClient) GetField(ctx context.Context, field string) (string, error) {
	body, err := c.doAPIRequest(ctx, "/"+urlutil.EncodePathSegment(field), "text/plain")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// GetIPField returns a single field for an explicitly supplied IP address via
// the server's /{ip}/{field} route. The field name is normalized to the
// underscore spelling that route expects.
func (c *APIClient) GetIPField(ctx context.Context, ip, field string) (string, error) {
	path := "/" + urlutil.EncodePathSegment(ip) + "/" + urlutil.EncodePathSegment(normalizeFieldName(field))
	body, err := c.doAPIRequest(ctx, path, "text/plain")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// AutodiscoverResponse contains the public discovery data from /api/autodiscover.
type AutodiscoverResponse struct {
	OK            bool                       `json:"ok"`
	Name          string                     `json:"name"`
	Version       string                     `json:"version"`
	APIVersion    string                     `json:"-"`
	BaseURL       string                     `json:"-"`
	URLs          []string                   `json:"urls"`
	Onion         string                     `json:"onion,omitempty"`
	I2P           string                     `json:"i2p,omitempty"`
	CLIVersions   map[string]CLIVersionEntry `json:"cli_versions"`
	CLIMinVersion string                     `json:"cli_min_version"`
	ServerName    string                     `json:"-"`
}

func (r *AutodiscoverResponse) UnmarshalJSON(data []byte) error {
	type apiVersion struct {
		CurrentVersion string `json:"current_version"`
	}
	type payload struct {
		Name          string                     `json:"name"`
		Version       string                     `json:"version"`
		API           apiVersion                 `json:"api"`
		URLs          []string                   `json:"urls"`
		Onion         string                     `json:"onion"`
		I2P           string                     `json:"i2p"`
		CLIVersions   map[string]CLIVersionEntry `json:"cli_versions"`
		CLIMinVersion string                     `json:"cli_min_version"`
		ServerName    string                     `json:"server_name"`
		APIVersion    string                     `json:"api_version"`
		BaseURL       string                     `json:"base_url"`
	}
	var envelope struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return err
	}
	payloadJSON := data
	if len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		payloadJSON = envelope.Data
	}
	var decoded payload
	if err := json.Unmarshal(payloadJSON, &decoded); err != nil {
		return err
	}
	name := decoded.Name
	if name == "" {
		name = decoded.ServerName
	}
	apiVersionValue := decoded.API.CurrentVersion
	if apiVersionValue == "" {
		apiVersionValue = decoded.APIVersion
	}
	urls := decoded.URLs
	if len(urls) == 0 && decoded.BaseURL != "" {
		urls = []string{decoded.BaseURL}
	}
	baseURL := ""
	if len(urls) > 0 {
		baseURL = urls[0]
	}
	*r = AutodiscoverResponse{
		OK: envelope.OK, Name: name, ServerName: name, Version: decoded.Version, APIVersion: apiVersionValue,
		BaseURL: baseURL, URLs: urls, Onion: decoded.Onion, I2P: decoded.I2P,
		CLIVersions: decoded.CLIVersions, CLIMinVersion: decoded.CLIMinVersion,
	}
	return nil
}

// CLIVersionEntry holds a platform-specific CLI version and its SHA-256 checksum.
type CLIVersionEntry struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// Autodiscover fetches /api/autodiscover and returns the response.
func (c *APIClient) Autodiscover(ctx context.Context) (*AutodiscoverResponse, error) {
	body, err := c.doAPIRequest(ctx, "/api/autodiscover", "application/json")
	if err != nil {
		return nil, err
	}
	var resp AutodiscoverResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode autodiscover: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("autodiscover response did not confirm success")
	}
	return &resp, nil
}

// DownloadBinary fetches /cli/binaries/{filename} and writes it to dst.
// Returns the number of bytes written.
func (c *APIClient) DownloadBinary(ctx context.Context, filename, dst string) (written int64, retErr error) {
	url := c.baseURL + "/cli/binaries/" + urlutil.EncodePathSegment(filename)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, fmt.Errorf("create request: %w", err)
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	if token := c.bearerToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.doWithRetry(ctx, req, true)
	if err != nil {
		return 0, &ConnectionError{URL: url, Err: err}
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close download response: %w", err))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return 0, &APIError{
			StatusCode: resp.StatusCode,
			URL:        url,
			Body:       fmt.Sprintf("downloading %s", filename),
		}
	}
	f, err := os.Create(dst)
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	n, err := io.Copy(f, resp.Body)
	if err != nil {
		if closeErr := f.Close(); closeErr != nil {
			return 0, errors.Join(fmt.Errorf("write download: %w", err), fmt.Errorf("close download file: %w", closeErr))
		}
		return 0, fmt.Errorf("write download: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("close download file: %w", err)
	}
	return n, nil
}

// doAPIRequest performs an HTTP GET request and returns the response body.
func (c *APIClient) doAPIRequest(ctx context.Context, path, accept string) (body []byte, retErr error) {
	requestURL := c.baseURL + path
	token := c.bearerToken()
	cache, cacheGeneration := c.cacheState()
	var stale *cachedResponse
	if cached, ok := c.cachedResponse(cache, requestURL, accept, token); ok {
		if !cached.MustRevalidate && cached.ExpiresAt.After(time.Now()) {
			return cached.Body, nil
		}
		stale = &cached
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", accept)
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if stale != nil {
		if stale.ETag != "" {
			req.Header.Set("If-None-Match", stale.ETag)
		} else if stale.LastModified != "" {
			req.Header.Set("If-Modified-Since", stale.LastModified)
		}
	}
	resp, err := c.doWithRetry(ctx, req, true)
	if err != nil {
		return nil, &ConnectionError{URL: requestURL, Err: err}
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close API response: %w", err))
		}
	}()
	if resp.StatusCode == http.StatusNotModified {
		if stale == nil {
			return nil, &APIError{StatusCode: resp.StatusCode, URL: requestURL, Body: "unexpected not-modified response"}
		}
		if cache == nil {
			return nil, &APIError{StatusCode: resp.StatusCode, URL: requestURL, Body: "cache disabled during revalidation"}
		}
		now := time.Now()
		expiresAt, noStore, mustRevalidate, hasFreshness := cacheFreshness(resp.Header, now, cache.ttl)
		if noStore {
			c.removeCachedResponse(cache, requestURL, accept, token)
			return stale.Body, nil
		}
		if hasFreshness {
			stale.ExpiresAt = expiresAt
			stale.MustRevalidate = mustRevalidate
		}
		if value := resp.Header.Get("ETag"); value != "" {
			stale.ETag = value
		}
		if value := resp.Header.Get("Last-Modified"); value != "" {
			stale.LastModified = value
		}
		c.storeResponse(cache, cacheGeneration, requestURL, accept, token, *stale)
		return stale.Body, nil
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			URL:        requestURL,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	if cache != nil {
		expiresAt, noStore, mustRevalidate, _ := cacheFreshness(resp.Header, time.Now(), cache.ttl)
		if noStore {
			c.removeCachedResponse(cache, requestURL, accept, token)
		} else if resp.StatusCode == http.StatusOK {
			c.storeResponse(cache, cacheGeneration, requestURL, accept, token, cachedResponse{
				ExpiresAt:      expiresAt,
				MustRevalidate: mustRevalidate,
				Body:           body,
				ETag:           resp.Header.Get("ETag"),
				LastModified:   resp.Header.Get("Last-Modified"),
			})
		}
	}
	return body, nil
}
