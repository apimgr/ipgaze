# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Keep obsolete project-owned endpoints as compatibility shims or invent redirects/deprecation periods; remove legacy routes as AI.md requires.
- Change response formats, route names, auth, or status codes based on existing code instead of the route contract.
- Expose internal metrics/debug endpoints publicly or publish health fields that AI.md classifies as private.
- Build OpenAPI/GraphQL/documentation routes that drift from registered handlers.
- Disable TLS verification, weaken certificate validation, or expose private keys/certificate credentials.

## CRITICAL - ALWAYS DO

- Implement health/version endpoints and the exact response/exit semantics in PART 13.
- Use the `/api/{api_version}/...` route structure and route inventory in IDEA.md; preserve explicitly required external compatibility.
- Pair user-facing API routes and pages as specified; machine-only endpoints remain API-only where explicitly excepted.
- Validate methods, path/query/body input, content negotiation, pagination, errors, and non-interactive output exactly as PART 14 defines.
- Keep OpenAPI annotations and GraphQL schema in sync with the real API; ensure generated path parameters and auth are explicit.
- Use TLS 1.2+ and the PART 15 certificate/Let's Encrypt rules; handle renewal and failure safely.

## KEY RULES SUMMARY

- Web pages negotiate HTML/JSON/plain text according to client context and explicit Accept headers.
- API routes default to JSON; `.txt` aliases and explicit negotiation follow their documented contracts.
- Health and metrics do not substitute for each other; private metrics require the configured credential.
- Do not expose secrets, internal IPs/hostnames, filesystem paths, or connection strings in public health/errors.
- Swagger/OpenAPI and GraphQL are complete, usable, and accurately reflect implemented behavior.

For complete details, see AI.md PART 13, 14, 15
