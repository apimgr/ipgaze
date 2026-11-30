# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never create an undocumented route, response envelope, or compatibility alias.
- Never expose credentials, internal paths, or private network details in health output.
- Never return ad-hoc error fields or incorrect HTTP status codes.
- Never weaken TLS or certificate validation to make a connection succeed.

## CRITICAL - ALWAYS DO
- Keep REST, OpenAPI/Swagger, and GraphQL definitions in sync.
- Use the canonical API version path, response/error shapes, pagination, and content negotiation.
- Keep health endpoints available during maintenance and report dependency status accurately.
- Support configured manual certificates and scheduled ACME renewal with safe TLS defaults.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| Canonical REST prefix? | `/api/{api_version}/`. | PART 14 |
| Where is maintenance state exposed? | The health endpoint and its canonical maintenance object. | PART 12, 13 |

For complete details, see AI.md PART 13, 14, 15
