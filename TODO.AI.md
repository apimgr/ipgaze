# TODO

- [ ] Specify and implement the planned ifconfig.me, ipinfo.io, and ipify compatibility profiles without changing the canonical IPGaze API or the existing echoip contract.
- [ ] Implement PART 17 remote Loki delivery and wire its live state into `/server/metrics/loki`; the status-only response is in place, but the configurable asynchronous sink, bounded queue, retry behavior, and delivery state are absent.
- [ ] Implement PART 17 remote RFC 5424 syslog delivery over UDP, octet-counted TCP, and verified TLS, including secret path resolution, credential/certificate handling, and bounded asynchronous queue behavior.
- [ ] Add an operator-accessible forced blocklist refresh that bypasses only the per-source one-hour throttle; `BlocklistManager.Update(true)` exists but no CLI/API caller exposes it.
- [ ] Complete the PART 12 config-key matrix comparison against every config struct, default, validation path, reload behavior, and sample YAML; the current pass verified the main request-limit/cache keys but did not establish exhaustive parity.
- [ ] Complete the PARTS 6–15 line-by-line comparison for all remaining mode/startup, CLI/server binary, API/error behavior, health/version, and TLS requirements; current targeted inspection found and fixed the concrete issues listed in this change but is not an exhaustive requirement ledger.
