# TODO

- [ ] Implement the PART 12 external-cache outage contract: when Valkey/Redis is unavailable, rate limiting must switch to the in-process counter seeded from the last `server.db` flush, continue periodic/shutdown flushes, log one warning, and report `features.cache.fallback: true`; current `RateLimiter` keeps using the failing external counter and denies requests, and health has no `features.cache` field.
- [ ] Complete the PART 12 config-key matrix comparison against every config struct, default, validation path, reload behavior, and sample YAML; the current pass verified the main request-limit/cache keys but did not establish exhaustive parity.
- [ ] Complete the PARTS 6–15 line-by-line comparison for all remaining mode/startup, CLI/server binary, API/error behavior, health/version, and TLS requirements; current targeted inspection found and fixed the concrete issues listed in this change but is not an exhaustive requirement ledger.
