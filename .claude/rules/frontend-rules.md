# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Use client-side rendering/routing, put business logic in JavaScript, or require JavaScript for core behavior.
- Add JavaScript for behavior available through HTML5/CSS, such as forms, validation, show/hide, dialogs, or tabs.
- Use inline CSS/JavaScript, desktop-first layout, JavaScript alerts, placeholder/“coming soon” pages, or empty routes.
- Let long IPs, tokens, hashes, UUIDs, or other values break mobile layouts.
- Create inaccessible controls, unlabeled inputs, insufficient contrast, or touch targets smaller than 44×44px.

## CRITICAL - ALWAYS DO

- Render pages with Go templates on the server; use progressive enhancement and keep core forms/flows functional without JS.
- Build mobile-first, dark-first responsive pages with dark/light/auto theme support and the shared design tokens.
- Meet WCAG 2.1 AA, visible focus, semantic HTML, accessible names, keyboard navigation, and 44×44px minimum touch targets.
- Put assets in embedded static files; use same-origin paths and CSP-compatible externalized CSS/JS.
- Source about/help content from actual IDEA.md product behavior; privacy, terms, contact, security, and related pages from their specified config/default sources.
- Wrap suitable long strings with `word-break`/`overflow-wrap`; use the specific scroll-box treatment for onion/I2P copy targets.
- Keep all public and operator pages fully implemented, current, and translated.

## KEY RULES SUMMARY

| Task | Location |
|---|---|
| Validation, rendering, business logic | Server |
| Theme toggle and browser-only APIs | Client JS only when required; enhancement only |
| Colors | Shared token system with accessible contrast; CSS mirrors canonical palette roles |
| Breakpoints | Base mobile; tablet at 768px; desktop at 1024px |

For complete details, see AI.md PART 16
