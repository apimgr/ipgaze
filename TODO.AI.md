# TODO

- [ ] Finish the PART 12 configuration matrix audit: compare every key, default, validator, reload rule, secret destination, generated YAML field, and documentation entry against the current `AppConfig` and runtime consumers. The canonical root `log.*` and `metrics.loki.*` mapping is implemented.
- [ ] Finish the line-by-line PARTS 4, 6–15 audit for remaining behavior mismatches in compatibility routes, runtime modes, startup, CLI/server behavior, API errors, health/version output, and TLS. Apply the current PART 4 unsupported-route rule while checking the documented compatibility inventory; implement confirmed gaps with regression coverage.
- [ ] Finish the PART 17 operator notification matrix audit: verify event severity, email defaults and recipients, templates/locales, and lifecycle/deduplication behavior across defaults, validators, code, and docs. The stale GeoIP warning is implemented; no other concrete gap has been confirmed.
