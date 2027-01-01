// Package handler contains HTTP handlers organized by domain
// Per AI.md: handler/ for HTTP request handlers, route handlers, request/response logic
package handler

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/common/publicjson"
	"github.com/apimgr/ipgaze/src/common/theme"
	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/netutil"
	"github.com/apimgr/ipgaze/src/swagger"
)

// SpecialHandler handles special file routes (robots.txt, security.txt, etc.)
type SpecialHandler struct {
	// OnionAddress is the live .onion hostname published by the Tor manager (AI.md PART 12).
	// When non-empty, SecurityTxtHandler serves the Tor variant for matching requests.
	OnionAddress string
	// TorContactEmail is the contact email from server.tor.contact_email (AI.md PART 12).
	// Shown only on Tor responses; never falls back to the clearnet contact email.
	TorContactEmail string
	// SecurityContact is the public security contact resolved from
	// server.contact.security.email. Empty omits the mailto Contact line.
	SecurityContact         string
	SecurityContactResolver func(*http.Request) string
	// SecurityReportURL is the repository's private vulnerability reporting URL.
	SecurityReportURL   string
	ContactFormDisabled bool
	AvailableLanguages  []string
	DefaultLanguage     string
	BrandingTitle       string
	BrandingTagline     config.LocalizedText
	BrandingDescription config.LocalizedText
	// SecurityID returns the current rotating security.txt token.
	SecurityID func() (string, error)
	// PGPPublicKeyPath is {config_dir}/security/pgp.pub.asc (AI.md PART 11
	// "GPG Keypair Management"). Empty or missing file means no keypair yet.
	PGPPublicKeyPath string
	// PGPFingerprint returns the active keypair fingerprint for security.txt comments.
	PGPFingerprint func() string
	// CommitID is the running build's short commit hash. Embedded into the
	// service worker's CACHE_VERSION (AI.md PART 16 "Cache Versioning &
	// Updates") so sw.js changes byte-for-byte on every deploy — without
	// this, the file is otherwise static across builds and the browser
	// never detects an update, so install/activate never rerun and old
	// caches are never purged.
	CommitID string
	// AssetStamp is the running build's {project_version}-{short_commit}
	// cache-busting stamp (Server.AssetStamp). ManifestHandler and
	// ServiceWorkerHandler use it as the ETag for their "no-cache" response
	// headers (AI.md PART 9 "HTTP Cache Headers": "/sw.js and manifest.json"
	// — never immutable, so the browser always revalidates and reliably sees
	// the next deploy).
	AssetStamp string
	// RobotsAllow and RobotsDeny mirror web.robots (AI.md PART 16).
	RobotsAllow []string
	RobotsDeny  []string
	// Trust resolves whether the request's peer is a trusted proxy, so the
	// robots.txt "Sitemap:" line is built from the same request-aware URL
	// builder every other absolute URL uses.
	Trust *netutil.TrustResolver
	// BaseURLPath is the configured mount prefix used when no trusted proxy
	// supplies a request-specific prefix.
	BaseURLPath string
	APIVersion  string
	// APIV1OperationIDs contains the versioned API operations registered by
	// the active runtime router. llms.txt uses it to omit disabled endpoints.
	APIV1OperationIDs map[string]struct{}
	// APIV1RouteDefinitions is the handler-bearing registry snapshot mounted by the
	// active router and shared with OpenAPI and MCP discovery.
	APIV1RouteDefinitions []swagger.Route
}

// NewSpecialHandler creates a new SpecialHandler.
func NewSpecialHandler() *SpecialHandler {
	return &SpecialHandler{
		RobotsAllow: []string{"/", "/api"},
		APIVersion:  "v1",
	}
}

// assetStampOrCommit returns AssetStamp when wired, falling back to CommitID
// (or "v1") so /sw.js and /manifest.json still carry a stable ETag in
// contexts that construct SpecialHandler directly (e.g. tests) without
// wiring the full build stamp.
func (h *SpecialHandler) assetStampOrCommit() string {
	if h.AssetStamp != "" {
		return h.AssetStamp
	}
	if h.CommitID != "" {
		return h.CommitID
	}
	return "v1"
}

// isTorRequest reports whether the request's Host matches the configured onion address.
func (h *SpecialHandler) isTorRequest(r *http.Request) bool {
	if h.Trust != nil && netutil.IsTorRequest(r, h.Trust) {
		return true
	}
	if h.OnionAddress == "" {
		return false
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	return strings.EqualFold(host, h.OnionAddress)
}

// RobotsTxtHandler serves robots.txt.
// Recognized AI crawlers inherit the wildcard block above and get no stanza of
// their own while allowed; each denied crawler renders its own
// "User-agent: {bot}" / "Disallow: /" pair, since a bot's own block overrides
// the wildcard Allow for that bot only (AI.md PART 16 "AI Crawler Rules").
func (h *SpecialHandler) RobotsTxtHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprintln(w, "User-agent: *")
	basePath := h.baseURLPath(r)
	withBasePath := func(path string) string {
		if basePath == "" {
			return path
		}
		if path == "/" {
			return basePath + "/"
		}
		return basePath + "/" + strings.TrimLeft(path, "/")
	}
	for _, path := range h.RobotsAllow {
		if path = strings.TrimSpace(path); path != "" {
			_, _ = fmt.Fprintln(w, "Allow: "+withBasePath(path))
		}
	}
	for _, path := range h.RobotsDeny {
		if path = strings.TrimSpace(path); path != "" {
			_, _ = fmt.Fprintln(w, "Disallow: "+withBasePath(path))
		}
	}
	// AI.md PART 16 "robots.txt" requires the generated file to point crawlers
	// at the sitemap. The URL is request-aware so a proxied or Tor request
	// gets the host it actually arrived on.
	_, _ = fmt.Fprintln(w, "Sitemap: "+netutil.BuildURL(r, h.Trust, "/sitemap.xml"))
}

// hasPGPKey reports whether a project PGP keypair exists on disk.
func (h *SpecialHandler) hasPGPKey() bool {
	if h.PGPPublicKeyPath == "" {
		return false
	}
	_, err := os.Stat(h.PGPPublicKeyPath)
	return err == nil
}

// PGPKeyAvailable reports whether the configured public key can be served.
func (h *SpecialHandler) PGPKeyAvailable() bool {
	return h.hasPGPKey()
}

// SecurityTxtHandler serves security.txt.
// When the request is a Tor request (Host matches tor.onion_address), a Tor-safe
// variant is served per AI.md PART 12: all URLs use the onion address, no clearnet
// FQDN appears, Preferred-Languages is omitted, and server.tor.contact_email is used if set.
// The Encryption: line (AI.md PART 11) is emitted while a project PGP keypair exists.
func (h *SpecialHandler) SecurityTxtHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	expires := time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02T15:04:05.000Z")
	if h.isTorRequest(r) {
		// Tor variant: all URLs use the onion address, no clearnet FQDN (AI.md PART 12).
		base := strings.TrimRight(netutil.BuildURL(r, h.Trust, ""), "/")
		if !h.ContactFormDisabled {
			if securityID, err := h.currentSecurityID(); err == nil && securityID != "" {
				if base != "" {
					_, _ = fmt.Fprintln(w, "Contact: "+base+"/server/contact?security_id="+securityID)
				}
			}
		}
		if h.TorContactEmail != "" {
			_, _ = fmt.Fprintln(w, "Contact: mailto:"+h.TorContactEmail)
		}
		_, _ = fmt.Fprintln(w, "Expires: "+expires)
		if base != "" {
			_, _ = fmt.Fprintln(w, "Policy: "+base+"/server/security/policy")
		}
		if h.hasPGPKey() && base != "" {
			_, _ = fmt.Fprintln(w, "Encryption: "+base+"/.well-known/pgp-key.asc")
			h.writePGPFingerprintComment(w)
		}
		if base != "" {
			_, _ = fmt.Fprintln(w, "Canonical: "+base+"/.well-known/security.txt")
		}
		return
	}
	contact := h.SecurityContact
	if h.SecurityContactResolver != nil {
		contact = h.SecurityContactResolver(r)
	}
	base := strings.TrimRight(netutil.BuildURL(r, h.Trust, ""), "/")
	if h.SecurityReportURL != "" {
		_, _ = fmt.Fprintln(w, "Contact: "+h.SecurityReportURL)
	}
	if !h.ContactFormDisabled {
		if securityID, err := h.currentSecurityID(); err == nil && securityID != "" {
			if base != "" {
				_, _ = fmt.Fprintf(w, "Contact: %s/server/contact?security_id=%s\n", base, securityID)
			}
		}
	}
	if contact != "" {
		_, _ = fmt.Fprintln(w, "Contact: mailto:"+contact)
	}
	_, _ = fmt.Fprintln(w, "Expires: "+expires)
	if base != "" {
		_, _ = fmt.Fprintln(w, "Policy: "+base+"/server/security/policy")
	}
	if h.hasPGPKey() && base != "" {
		_, _ = fmt.Fprintf(w, "Encryption: %s/.well-known/pgp-key.asc\n", base)
		h.writePGPFingerprintComment(w)
	}
	if !netutil.IsI2PRequest(r, h.Trust) {
		if preferred := h.securityPreferredLanguages(); preferred != "" {
			_, _ = fmt.Fprintln(w, "Preferred-Languages: "+preferred)
		}
	}
	if base != "" {
		_, _ = fmt.Fprintln(w, "Canonical: "+base+"/.well-known/security.txt")
	}
}

func (h *SpecialHandler) securityPreferredLanguages() string {
	languages := append([]string(nil), h.AvailableLanguages...)
	if len(languages) <= 1 {
		return ""
	}
	defaultLanguage := strings.TrimSpace(h.DefaultLanguage)
	ordered := make([]string, 0, len(languages))
	for _, language := range languages {
		if strings.EqualFold(language, defaultLanguage) {
			ordered = append(ordered, language)
			break
		}
	}
	for _, language := range languages {
		if !strings.EqualFold(language, defaultLanguage) {
			ordered = append(ordered, language)
		}
	}
	if len(ordered) <= 1 {
		return ""
	}
	return strings.Join(ordered, ", ")
}

func (h *SpecialHandler) writePGPFingerprintComment(w http.ResponseWriter) {
	if h.PGPFingerprint == nil {
		return
	}
	if fingerprint := h.PGPFingerprint(); isValidPGPFingerprint(fingerprint) {
		_, _ = fmt.Fprintln(w, "# PGP Fingerprint: "+strings.ToUpper(fingerprint))
	}
}

func isValidPGPFingerprint(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') && (char < 'A' || char > 'F') {
			return false
		}
	}
	return true
}

func (h *SpecialHandler) currentSecurityID() (string, error) {
	if h.SecurityID == nil {
		return "", nil
	}
	return h.SecurityID()
}

// PGPKeyHandler serves the project's PGP public key (AI.md PART 11
// "GPG Keypair Management"), ASCII-armored, at /.well-known/pgp-key.asc.
// 404 if no keypair has been generated yet.
func (h *SpecialHandler) PGPKeyHandler(w http.ResponseWriter, r *http.Request) {
	if !h.hasPGPKey() {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(h.PGPPublicKeyPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	_, _ = w.Write(data)
}

// ManifestHandler serves the PWA web app manifest per AI.md PART 16.
// Icons are served from /static/icons/ in multiple sizes including maskable variants.
func (h *SpecialHandler) ManifestHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/manifest+json")
	// Never immutable (AI.md PART 9 "HTTP Cache Headers"): the browser must
	// see a changed manifest.json promptly on its next revalidation.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+h.assetStampOrCommit()+`"`)
	basePath := h.baseURLPath(r)
	name := "IPGaze"
	description := ""
	if h.BrandingTitle != "" {
		name = h.BrandingTitle
	}
	description = h.BrandingDescription.ForLanguageWithFallback(i18n.DetectLocale(r), h.DefaultLanguage)
	if cfg := config.GetCurrentServerConfig(); cfg != nil {
		if h.BrandingTitle == "" && cfg.Server.Branding.Title != "" {
			name = cfg.Server.Branding.Title
		}
		if h.BrandingDescription.Text == "" && len(h.BrandingDescription.Values) == 0 {
			description = cfg.Server.Branding.Description.ForLanguageWithFallback(i18n.DetectLocale(r), cfg.Server.I18n.DefaultLanguage)
		}
	}
	manifest := fmt.Sprintf(`{
  "name": %q,
  "short_name": %q,
  "description": %q,
  "start_url": "%s/?source=pwa",
  "scope": "%s/",
  "display": "standalone",
  "orientation": "any",
  "background_color": "%s",
  "theme_color": "%s",
  "categories": ["utilities"],
  "icons": [
    {
      "src": "/static/icons/icon-72.png",
      "sizes": "72x72",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-96.png",
      "sizes": "96x96",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-128.png",
      "sizes": "128x128",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-144.png",
      "sizes": "144x144",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-152.png",
      "sizes": "152x152",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-192.png",
      "sizes": "192x192",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-384.png",
      "sizes": "384x384",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-512.png",
      "sizes": "512x512",
      "type": "image/png"
    },
    {
      "src": "/static/icons/icon-maskable-192.png",
      "sizes": "192x192",
      "type": "image/png",
      "purpose": "maskable"
    },
    {
      "src": "/static/icons/icon-maskable-512.png",
      "sizes": "512x512",
      "type": "image/png",
      "purpose": "maskable"
    }
  ]
	}`, name, name, description, basePath, basePath, theme.ThemePaletteDark.Background, theme.ThemePaletteDark.Primary)
	manifest = strings.ReplaceAll(manifest, `"/static/`, `"`+basePath+`/static/`)
	encoded, err := publicjson.SanitizeDocument([]byte(manifest), false)
	if err != nil {
		http.Error(w, i18n.T(r.Context(), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(encoded)
}

// ServiceWorkerHandler serves the PWA service worker per AI.md PART 16.
// Handles install (pre-cache), activate (clean old caches), and fetch fallback behavior.
func (h *SpecialHandler) ServiceWorkerHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript")
	// Never immutable (AI.md PART 9 "HTTP Cache Headers"): a long-cached
	// sw.js would delay every other update mechanism.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+h.assetStampOrCommit()+`"`)
	// CACHE_VERSION is tied to the running build's commit so this file's
	// bytes change on every deploy — the browser's periodic sw.js byte
	// comparison then reliably detects updates and reruns install/activate.
	cacheVersion := h.assetStampOrCommit()
	basePath := h.baseURLPath(r)
	sw := `// IPGaze Service Worker — per AI.md PART 16
const CACHE_VERSION = '` + cacheVersion + `';
const CACHE_NAME = 'ipgaze-cache-' + CACHE_VERSION;
const STRINGS_CACHE = 'ipgaze-offline-strings-' + CACHE_VERSION;
const VARIANT_KEY = '/__offline/current-variant';
const validVariant = function(value) {
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
};
const offlineKey = function(variant, url) {
  return new Request(new URL('/__offline/' + variant + url.pathname + url.search, self.location.origin));
};

async function currentVariant(cache) {
  const stored = await cache.match(VARIANT_KEY);
  const variant = stored ? await stored.text() : '';
  return validVariant(variant) ? variant : '';
}

// Delete every cached variant of a URL when it stops being public.
async function deleteOfflineCopies(cache, url) {
  const wanted = url.pathname + url.search;
  for (const key of await cache.keys()) {
    const cachedURL = new URL(key.url);
    if (!cachedURL.pathname.startsWith('/__offline/')) continue;
    const rest = cachedURL.pathname.slice('/__offline/'.length);
    const slash = rest.indexOf('/');
    if (slash > 0 && rest.slice(slash) + cachedURL.search === wanted) await cache.delete(key);
  }
}

const PRECACHE_ASSETS = [
  '/theme.css?v=` + cacheVersion + `',
  '/static/css/common.css?v=` + cacheVersion + `',
  '/static/css/components.css?v=` + cacheVersion + `',
  '/static/css/public.css?v=` + cacheVersion + `',
  '/static/js/app.js?v=` + cacheVersion + `',
  '/static/icons/icon-192.png?v=` + cacheVersion + `',
  '/static/icons/icon-512.png?v=` + cacheVersion + `'
];

// INSTALL — pre-cache assets. A first installation activates automatically;
// an update waits for the user to accept it or for existing tabs to close.
self.addEventListener('install', function(event) {
  event.waitUntil(
    Promise.all(PRECACHE_ASSETS.map(function(url) { return fetchAndCacheStatic(url); }))
  );
});

// ACTIVATE — clean up stale caches from prior versions
self.addEventListener('activate', function(event) {
  event.waitUntil(
    caches.keys()
      .then(function(keys) {
        return Promise.all(
          keys
            .filter(function(key) {
              var appCache = key.startsWith('ipgaze-cache-') || key.startsWith('ipgaze-offline-strings');
              return appCache && key !== CACHE_NAME && key !== STRINGS_CACHE;
            })
            .map(function(key) { return caches.delete(key); })
        );
      })
      .then(function() { return self.clients.claim(); })
  );
});

// MESSAGE — the page's "Update Now" control posts SKIP_WAITING so a waiting
// worker activates without requiring every tab to close first. The page
// reloads itself on the resulting controllerchange event.
self.addEventListener('message', function(event) {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
  if (event.data && event.data.type === 'OFFLINE_VARIANT' && validVariant(event.data.variant || '')) {
    event.waitUntil(caches.open(CACHE_NAME).then(function(cache) {
      return cache.put(VARIANT_KEY, new Response(event.data.variant));
    }));
  }
});

// Navigation fetches are bounded so server restarts cannot leave a tab loading forever.
const NAV_TIMEOUT_MS = 8000;
const STATIC_CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_CACHE_BYTES = 50 * 1024 * 1024;
async function cacheResponseIfWithinLimits(cache, request, response) {
  var bytes = await response.clone().arrayBuffer();
  if (bytes.byteLength > MAX_CACHE_BYTES) return false;
  var total = bytes.byteLength;
  for (const key of await cache.keys()) {
    if (key.url === new Request(request).url) continue;
    const existing = await cache.match(key);
    if (!existing) continue;
    const storedBytesHeader = existing.headers.get('X-IPGaze-Cache-Bytes');
    const storedBytes = Number(storedBytesHeader);
    total += storedBytesHeader !== null && Number.isFinite(storedBytes) && storedBytes >= 0
      ? storedBytes
      : (await existing.clone().arrayBuffer()).byteLength;
    if (total > MAX_CACHE_BYTES) return false;
  }
  if (self.navigator.storage && typeof self.navigator.storage.estimate === 'function') {
    try {
      const estimate = await self.navigator.storage.estimate();
      if (Number.isFinite(estimate.quota) && Number.isFinite(estimate.usage)
          && estimate.quota - estimate.usage < bytes.byteLength) return false;
    } catch (error) {
      // The explicit per-cache size limit still applies when quota is unavailable.
    }
  }
  const headers = new Headers(response.headers);
  headers.set('X-IPGaze-Cache-Bytes', String(bytes.byteLength));
  await cache.put(request, new Response(bytes, {
    status: response.status,
    statusText: response.statusText,
    headers: headers
  }));
  return true;
}
function withTimeout(promise, ms) {
  return new Promise(function(resolve, reject) {
    var timer = setTimeout(function() { reject(new Error('navigation timeout')); }, ms);
    promise.then(function(value) {
      clearTimeout(timer);
      resolve(value);
    }, function(error) {
      clearTimeout(timer);
      reject(error);
    });
  });
}

// A failed navigation fetch is retried once within the original timeout budget.
async function fetchNavigation(request) {
  var deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    var remaining = deadline - Date.now();
    if (remaining <= 0) { throw error; }
    return withTimeout(fetch(request), remaining);
  }
}

// FETCH — navigations are network-first; versioned static assets are cache-first.
self.addEventListener('fetch', function(event) {
  var url = new URL(event.request.url);
  // Only same-origin GET is handled here; cross-origin requests and non-GET
  // methods fall through to the browser untouched — respondWith() is never
  // called for them.
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) {
    return;
  }
  // API calls are never cached
  if (url.pathname.startsWith('/api/')) {
    return;
  }
  if (event.request.mode === 'navigate') {
    event.respondWith(
      fetchNavigation(event.request)
        .then(function(response) {
          var variant = response.headers.get('X-Offline-Variant') || '';
          if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public') {
            if (validVariant(variant)) {
              var copy = response.clone();
              event.waitUntil(caches.open(CACHE_NAME).then(function(cache) {
                return cacheResponseIfWithinLimits(cache, offlineKey(variant, url), copy);
              }).catch(function() {}));
            } else {
              event.waitUntil(caches.open(CACHE_NAME).then(function(cache) {
                return deleteOfflineCopies(cache, url);
              }).catch(function() {}));
            }
          } else {
            event.waitUntil(caches.open(CACHE_NAME).then(function(cache) {
              return deleteOfflineCopies(cache, url);
            }).catch(function() {}));
          }
          return response;
        })
        .catch(function() {
          // Every branch MUST resolve to a real Response — a chain ending on
          // "cached || caches.match(...)" can itself miss and resolve
          // undefined, which the browser renders as net::ERR_FAILED instead
          // of a page (AI.md PART 16 service-worker guaranteed-Response rule).
          return caches.open(CACHE_NAME).then(function(cache) {
            return currentVariant(cache).then(function(variant) {
              return variant ? cache.match(offlineKey(variant, url)) : undefined;
            });
          }).then(function(cached) {
            return cached || offlineFallbackResponse(url.href);
          });
        })
        .catch(function() {
          return offlineFallbackResponse(url.href);
        })
    );
    return;
  }
  event.respondWith(
    caches.open(CACHE_NAME).then(function(cache) { return cache.match(event.request); }).then(function(cached) {
      if (cached) {
        var cachedAt = Number(cached.headers.get('X-IPGaze-Cached-At'));
        if (cachedAt > 0 && Date.now() - cachedAt < STATIC_CACHE_MAX_AGE_MS) { return cached; }
        return caches.open(CACHE_NAME).then(function(cache) { return cache.delete(event.request); }).then(function() {
          return fetchAndCacheStatic(event.request);
        });
      }
      return fetchAndCacheStatic(event.request);
    }).catch(function() {
      return new Response('', { status: 504, statusText: 'Gateway Timeout' });
    })
  );
});

async function fetchAndCacheStatic(request) {
  var response = await fetch(request);
  if (response.ok && !response.redirected) {
    var copy = response.clone();
    var headers = new Headers(copy.headers);
    headers.set('X-IPGaze-Cached-At', String(Date.now()));
    var expiringCopy = new Response(copy.body, {
      status: copy.status,
      statusText: copy.statusText,
      headers: headers
    });
    try {
      await caches.open(CACHE_NAME).then(function(cache) {
        return cacheResponseIfWithinLimits(cache, request, expiringCopy);
      });
    } catch (error) {
      // Cache storage may be unavailable; keep the successful network response.
    }
  }
  return response;
}

const DEFAULT_STRINGS = {
  lang: 'en', dir: 'ltr', title: 'Offline', heading: 'You are offline',
  message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
  unavailable_title: 'Site unavailable', unavailable_heading: 'This page could not be loaded',
  unavailable_message: 'The site did not respond. It may be restarting; use the link below to retry.',
  reload: 'Reload'
};
function escapeHtml(text) {
  return String(text).replace(/[&<>\"]/g, function(c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;' }[c];
  });
}
function offlineFallbackResponse(rawUrl) {
  return (async function() {
    var strings = DEFAULT_STRINGS;
    try {
      var cache = await caches.open(STRINGS_CACHE);
      var stored = await cache.match('/offline-strings.json');
      if (stored) {
        strings = Object.assign({}, DEFAULT_STRINGS, await stored.json());
      }
    } catch (error) {
      strings = DEFAULT_STRINGS;
    }
    var target = '/';
    try {
      var requestedURL = new URL(rawUrl, self.location.origin);
      if (requestedURL.origin === self.location.origin) {
        target = requestedURL.pathname + requestedURL.search;
      }
    } catch (error) {
      target = '/';
    }
    var offline = self.navigator.onLine === false;
    var title = offline ? strings.title : strings.unavailable_title;
    var heading = offline ? strings.heading : strings.unavailable_heading;
    var message = offline ? strings.message : strings.unavailable_message;
    return new Response(
      '<!doctype html><html lang="' + escapeHtml(strings.lang) + '" dir="' + escapeHtml(strings.dir) + '"><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>' + escapeHtml(title) + '</title>'
        + '<link rel="stylesheet" href="/static/css/common.css?v=` + cacheVersion + `"><link rel="stylesheet" href="/theme.css?v=` + cacheVersion + `"><link rel="stylesheet" href="/static/css/components.css?v=` + cacheVersion + `"><link rel="stylesheet" href="/static/css/public.css?v=` + cacheVersion + `">'
        + '</head><body class="offline-page"><main id="main-content" role="main" class="main-content" tabindex="-1" autofocus><div class="container container-sm"><div class="offline-card"><h1>' + escapeHtml(heading) + '</h1><p>' + escapeHtml(message) + '</p><a class="btn btn-primary" href="' + escapeHtml(target) + '">' + escapeHtml(strings.reload) + '</a></div></div></main></body></html>',
      { status: 503, statusText: 'Service Unavailable', headers: { 'Content-Type': 'text/html; charset=utf-8' } }
    );
  })();
}
	`
	if basePath != "" {
		sw = strings.ReplaceAll(sw, "'/", "'"+basePath+"/")
	}
	_, _ = fmt.Fprintln(w, sw)
}

func (h *SpecialHandler) baseURLPath(r *http.Request) string {
	configured := strings.TrimSpace(h.BaseURLPath)
	if h.Trust != nil && h.Trust.IsTrustedPeer(r) {
		for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := strings.TrimSpace(r.Header.Get(name)); value != "" {
				configured = value
				break
			}
		}
	}
	configured = "/" + strings.Trim(configured, "/")
	if configured == "/" {
		return ""
	}
	clean := path.Clean(configured)
	if clean == "." || clean == "/" || strings.Contains(clean, "\\") {
		return ""
	}
	return clean
}

// LLMsTxtHandler serves llms.txt for AI agent discovery per AI.md PART 11.
// Served at both /.well-known/llms.txt and /llms.txt.
func (h *SpecialHandler) LLMsTxtHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	apiVersion := h.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	apiBaseURL := netutil.BuildURL(r, h.Trust, "/api/"+apiVersion)
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{}, apiBaseURL, "en")
	apiIntro := `## API
Versioned API base URL: ` + apiBaseURL + `
Echoip-compatible routes use the site root.
Authentication: None required for public endpoints
`
	cfg := config.GetCurrentServerConfig()
	projectName := "IPGaze"
	description := ""
	if h.BrandingTitle != "" {
		projectName = h.BrandingTitle
	}
	description = h.BrandingDescription.ForLanguageWithFallback(i18n.DetectLocale(r), h.DefaultLanguage)
	if cfg != nil {
		if h.BrandingTitle == "" && cfg.Server.Branding.Title != "" {
			projectName = cfg.Server.Branding.Title
		}
		if h.BrandingDescription.Text == "" && len(h.BrandingDescription.Values) == 0 {
			description = cfg.Server.Branding.Description.ForLanguageWithFallback(i18n.DetectLocale(r), cfg.Server.I18n.DefaultLanguage)
		}
	}
	content := "# " + projectName + "\n"
	if description != "" {
		content += "> " + description + "\n"
	}
	content += "> echoip-compatible API — same routes, same response formats.\n\n" + apiIntro
	content += "\n"
	if cfg != nil {
		apiContact := cfg.Server.Contact.General.Email
		securityContact := config.ResolvePublicSecurityContact(cfg, RequestFQDN(r, h.Trust))
		content += "Read rate limit: " + llmsReadRateLimit(cfg) + "\n"
		content += "MCP: " + strings.TrimSuffix(netutil.BuildURL(r, h.Trust, ""), "/") + "/mcp (Streamable HTTP; Bearer token required)\n\n"
		content += "## Contact\nAPI issues: " + llmsContact(apiContact) + "\nSecurity: " + llmsContact(securityContact) + "\n"
		if cfg.Web.LLMs.IncludeEndpoints {
			content += "\n## Endpoints\n"
			routes := swagger.LLMRouteDefinitions()
			for _, endpoint := range llmsAPIRouteDefinitions(routes, h.APIV1OperationIDs, h.APIVersion) {
				content += "- " + endpoint + "\n"
			}
		}
		if cfg.Web.LLMs.IncludeSchemas && len(spec.Components.Schemas) > 0 {
			content += "\n## Schemas\n"
			names := make([]string, 0, len(spec.Components.Schemas))
			for name := range spec.Components.Schemas {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				schema := spec.Components.Schemas[name]
				encoded, err := publicjson.Marshal(schema, false)
				if err == nil {
					content += "\n### " + name + "\n```json\n" + string(encoded) + "```\n"
				}
			}
		}
		for _, section := range validLLMCustomSections(cfg.Web.LLMs.CustomSections) {
			content += "\n## " + html.EscapeString(section.Title) + "\n\n" + safeLLMMarkdown(section.Content) + "\n"
		}
	}
	content += `
## Capabilities
- IPv4 and IPv6 support
- GeoIP lookup (country, city, region, ASN, coordinates, timezone)
- Reverse DNS hostname lookup
- Port reachability testing
- echoip-compatible API surface
- GraphQL endpoint for flexible queries
- OpenAPI/Swagger documentation at /swagger
- Streamable HTTP MCP endpoint at /mcp (Bearer token required)
- Prometheus metrics at /metrics (when enabled)

## Content Negotiation
- CLI tools (curl, wget, HTTPie) receive plain text
- Browsers receive HTML
- Accept: application/json returns JSON

`
	content += "\n## Source\nRepository: https://github.com/apimgr/ipgaze\nLicense: MIT\n"
	_, _ = fmt.Fprint(w, content)
}

func llmsAPIRouteDefinitions(routes []swagger.Route, active map[string]struct{}, apiVersion string) []string {
	endpoints := make([]string, 0, len(routes))
	if apiVersion == "" {
		apiVersion = "v1"
	}
	for _, route := range routes {
		if route.Internal || !route.Listed {
			continue
		}
		if active != nil && strings.HasPrefix(route.Path, "/api/v1") {
			if _, ok := active[route.OperationID]; !ok {
				continue
			}
		}
		path := strings.ReplaceAll(route.Path, "/api/v1", "/api/"+apiVersion)
		line := route.Method + " " + path
		if route.Summary != "" {
			line += " — " + route.Summary
		}
		endpoints = append(endpoints, line)
	}
	return endpoints
}

var llmMarkdownLink = regexp.MustCompile(`\]\(([^)]*)\)`)

func llmsContact(email string) string {
	if strings.TrimSpace(email) == "" {
		return "not configured"
	}
	return "mailto:" + email
}

func validLLMCustomSections(sections []config.LLMCustomSection) []config.LLMCustomSection {
	capacity := len(sections)
	if capacity > 10 {
		capacity = 10
	}
	valid := make([]config.LLMCustomSection, 0, capacity)
	for index, section := range sections {
		title := strings.TrimSpace(section.Title)
		content := strings.TrimSpace(section.Content)
		if index >= 10 || title == "" || len([]rune(title)) > 80 || strings.ContainsAny(title, "\r\n") || len([]rune(content)) > 4096 || content == "" {
			log.Printf("web.llms.custom_sections[%d] skipped: section exceeds content rules", index)
			continue
		}
		valid = append(valid, config.LLMCustomSection{Title: title, Content: content})
	}
	return valid
}

func safeLLMMarkdown(content string) string {
	content = html.EscapeString(content)
	return llmMarkdownLink.ReplaceAllStringFunc(content, func(match string) string {
		parts := llmMarkdownLink.FindStringSubmatch(match)
		if len(parts) != 2 {
			return "](#)"
		}
		parsed, err := url.Parse(strings.TrimSpace(parts[1]))
		if err != nil || parsed.IsAbs() && parsed.Scheme != "https" || strings.HasPrefix(parts[1], "//") {
			return "](#)"
		}
		return "](" + parts[1] + ")"
	})
}

func llmsReadRateLimit(cfg *config.AppConfig) string {
	requests, window := 120, 60
	if cfg != nil {
		if cfg.Limit.Read.Requests > 0 {
			requests = cfg.Limit.Read.Requests
		}
		if cfg.Limit.Read.Window > 0 {
			window = cfg.Limit.Read.Window
		}
	}
	if window%60 == 0 {
		minutes := window / 60
		unit := "minutes"
		if minutes == 1 {
			unit = "minute"
		}
		return fmt.Sprintf("%d requests per %d %s per IP", requests, minutes, unit)
	}
	unit := "seconds"
	if window == 1 {
		unit = "second"
	}
	return fmt.Sprintf("%d requests per %d %s per IP", requests, window, unit)
}
