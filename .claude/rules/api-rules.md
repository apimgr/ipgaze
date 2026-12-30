# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never retain obsolete project routes, compatibility shims, redirects, or duplicate handler trees. Only third-party compatibility routes explicitly declared in IDEA.md are exempt.
- Never add an unversioned API path except an exact exception in PART 14; aliases mount the same handler as their canonical route.
- Never expose credentials, paths, hostnames, private IPs, detailed errors, or internal endpoints in public health output.
- Never make health probes perform work: handlers read cached health state; probes run in the scheduler.
- Never return an ad-hoc JSON envelope, error shape, status code, or serialization. Health is the documented bare-object exception; compatibility, GraphQL, MCP, and binary routes use their native contracts.
- Never use client-side JavaScript for a capability provided by HTML5/CSS, or require JavaScript for core product functionality.
- Never weaken TLS verification, expose ACME credentials, or silently switch challenge types after failure.

## CRITICAL - ALWAYS DO
- Keep route registration, methoded route inventory, OpenAPI, GraphQL, MCP/llms exclusions, page registry, docs, and tests synchronized; use the route drift/parity tests.
- Record every project-defined public read's GraphQL field in IDEA.md, derived from its unique OpenAPI `operationId` by the PART 14 mapping; use only the documented exclusion reasons when no field applies.
- Keep the IDEA.md page/action inventory project-only with the required `Path`, `Method`, `Page or action`, `Auth`, `Purpose`, `Form fields`, and `Paired API route` columns; template routes stay in AI.md.
- Mark conditional OpenAPI operations with `x-mounted-when`, and exclude false conditions and `x-listed: false` operations from the served public document.
- Use `/api/{api_version}` for canonical APIs; plural resource collections, lowercase hyphenated paths, no trailing slash, and explicit methods in inventories. GET supports bodyless, state-free HEAD except WebSocket upgrades; test matching status/headers and no state change.
- Keep REST, OpenAPI, and GraphQL aligned: GraphQL exposes only eligible public reads, never mutations or private/token-gated/internal/binary/personalized/stateful/document/redirect routes; generated snapshots are reviewed and updated only for intentional API changes.
- Derive each GraphQL public read field from its unique OpenAPI `operationId`, path/query arguments and response schema; use the single `health` field with ordered `{name,status,message}` and `{name,value}` lists for dynamic health maps, and never expose arbitrary JSON scalars.
- Build only a compatibility contract fully specified in IDEA.md; do not stub an unspecified route or answer it with `501`. Full compatibility requires an explicit route inventory, collision resolution, and a fixture-backed status/header/body test per implemented route.
- Treat compatibility as feature compatibility by default. Add only the IDEA.md-declared target routes when route compatibility is requested; preserve exact target wire formats while reusing canonical services, tokens, authorization, limits, logging, and audit behavior.
- Apply exact content negotiation: API `.txt`, explicit JSON, explicit text, non-interactive/text-browser detection, then JSON default; frontend explicit JSON/HTML/text, own CLI JSON, text-browser no-JS HTML, HTTP-tool text, then HTML.
- Keep API responses in the specified success/error envelope, with pagination for lists, two-space JSON and one trailing newline; honor documented bare/native/binary exceptions.
- Every list route uses `page` (starting at 1) and `limit`, and returns only `pagination: {page, limit, total, pages}`. The default limit is 250 unless a route documents a lower default or maximum; `per_page` and `total_pages` are not valid names.
- Make frontend pages usable without JavaScript, with server-side validation and processing; JS only enhances a named capability impossible with HTML5/CSS.
- Keep every health representation coherent, ordered, public-safe, and backed by the same cached result. Report dependency and dataset failures with stable public-safe keys; never expose free-form failure detail.
- Preserve version and health invariants, status precedence, HTTP status mapping, and public maintenance/restart guidance across HTML, text, and JSON.
- Provide built-in Let's Encrypt support for HTTP-01, TLS-ALPN-01, and DNS-01; bind challenges through the normal listeners, encrypt DNS credentials at rest, validate before requests, and use secure TLS defaults.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Canonical API prefix? | `/api/{api_version}/`; use `APIBasePath()` rather than hardcoding a version. | PART 14 |
| Which unversioned API paths are allowed? | Only the exhaustive exception list in PART 14, plus IDEA-declared fixed third-party compatibility paths. | PART 14 |
| What does `/server/healthz` return? | One shared public-safe health snapshot: browser HTML, frontend text for CLI tools, JSON when explicitly requested; API health defaults to JSON except text selection. | PART 13, 14 |
| Does a health request run probes? | No. It reads cached results; core probes refresh every 30 seconds and dataset checks at most every 60 seconds and after reload/update. | PART 13 |
| What is the JSON success/error contract? | `{ "ok": true, "data": ... }` and `{ "ok": false, "error": ..., "message": ..., "details": ... }`, subject to documented route-native exceptions. | PART 14 |
| What TLS challenge methods are required? | HTTP-01, TLS-ALPN-01, and DNS-01; DNS credentials are encrypted in `secrets.yml`. | PART 15 |

## TERMINOLOGY
| Term | Meaning |
|---|---|
| `PAGE` | Browser-facing route, outside OpenAPI unless specifically documented otherwise. |
| `API` | Versioned API-class route or a listed API alias/compatibility route. |
| `INTERNAL` | Operator/internal route excluded from public OpenAPI, GraphQL, MCP, and llms.txt. |
| `Explicit Accept` | Exact parsed `application/json` or `text/plain` on API routes; quality zero and wildcards do not count. |
| `Last-good dataset` | Validated prior data retained when a refresh fails; health reports stale/unusable state per PART 13. |

## QUICK REFERENCE
- Before adding or changing a route, update its explicit inventory and every generated/documented surface required by its route class; remove superseded routes.
- Use the health route contract and format-specific serialization exactly; tests cover key order, route parity, HEAD state, negotiation, status, and health invariants.
- Make TLS and certificate failures explicit and safe; never log or return secret values.
- Keep metrics INTERNAL, token-protected per service by default, and out of health feature output and public API descriptions; only allow unauthenticated scraping on a firewalled internal network.

<!-- Refreshed against AI.md revision 8b5a7b0a604c (2026-12-29). -->

---
For complete details, see AI.md PART 13, PART 14, and PART 15
