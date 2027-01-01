# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add inline styles, inline event handlers, gratuitous JavaScript, or JS-only core flows.
- Never make a page invent its own header, footer, shell, or component styling.
- Never use an unlabelled form control, inaccessible icon control, or color-only status.
- Never link to a prohibited contact route, expose raw operator content without sanitizing it, or place credentials in HTML attributes.
- Never replace `<body>` during client recovery, claim the browser is offline when `navigator.onLine` is true, or render a network failure as an offline state while connectivity remains available.
- Never cache personalized/authenticated HTML, API responses, credentials, or form submissions; never retain offline strings across app build versions.
- Never intercept cross-origin requests, non-GET requests, or API requests with the service worker; never cache redirects, errors, or failed responses as successful pages.
- Never clear user data or caches on their behalf; never make installation or update actions appear outside their specified help-page location.
- Never link `/server/contact` from public pages; the reporting form is reachable only through the specified security reporting entry points.

## CRITICAL - ALWAYS DO
- Use server-rendered semantic HTML, the shared shell, theme tokens, shared components, and project facts sourced from IDEA.md.
- Give every page one `<main>`, one `<h1>`, labelled cards, accessible focus, and responsive layouts.
- Build no-JS POST/redirect flows first; JavaScript only enhances them.
- Use the shared header/footer, correct navigation placement, skip links, and localized strings.
- Follow the exact shared page-shell and partial order in PART 16; keep header, navigation, banner dock, main content, and footer in the shared shell.
- Keep public pages network-first and show a distinct “site unavailable” recovery when the request fails while the browser remains online; show the offline page only when browser connectivity is actually unavailable. Recovery remains inside the existing `<main>`.
- The service worker must always return a `Response`, use network-first navigation for HTML, and limit caching to explicitly public same-origin GET resources with the required cache key variants.
- Register the service worker only for the installed app, unless a declared push/sync feature renders the required service-worker marker; an ordinary browser tab must remove an old registration and register none.
- Keep pages server-rendered and useful without JavaScript; progressive enhancements must handle redirects, errors, and failed server responses without falsely reporting success.
- Keep project JavaScript in `static/js/app.js` only for the closed-list behaviors or in a declared `static/js/pages/{page}.js` / `static/js/components/{component}.js` file, at most 300 nonblank and noncomment lines per scoped file; load it after `app.js`, and declare every scoped feature in IDEA.md.
- Scoped JavaScript is progressive enhancement: no polling, client business logic, inline script, or `innerHTML`; the service worker caches only `app.js` among project JavaScript.
- Operator-authored external links on Tor and I2P pages are rendered as plain text.
- Labels and captions use `min(8rem, 100%)` sizing and wrap only at spaces.
- Keep theme, language, and app preference cookies HttpOnly and server-written only after Preferences consent; JavaScript never reads or writes them.
- Let the server own consent and banner-dismissal cookies. Their JavaScript enhancements submit the same forms and update the page only after a successful server response.
- The theme enhancement must detect the server's consent-required redirect before changing the current page's theme class.
- Verify both themes, keyboard use, mobile layout, and contrast requirements.
- Keep light, dark, and automatic theme behavior aligned with shared tokens; preserve responsive layouts, semantic landmarks, accessible names, focus behavior, and reduced-motion expectations.
- Keep shared `-sm` interactive controls at the 44 px `md` touch target below the `md` viewport breakpoint; use `--size-sm` from `md` upward. Components inside cards use container queries.
- Keep boot recovery inside the existing `<main>` so the shared skip links, header, navigation, banner dock, footer, and other shell partials remain intact.
- Version offline-string caches with the service-worker build and delete older app caches during activation.
- Keep install instructions and the supported install control in the dedicated Help `#install` card; show the button only when installation is supported.
- Keep offline behavior accurate: cached public pages may be shown offline, but an online network failure must identify an unavailable site, not claim offline status.
- Follow the exact template, navigation, header, partial, and footer contracts and the per-page requirements in PART 16; body scripts are last, with `app.js` first and then only the page's requested scoped scripts.
- Keep the client watchdog limited to its boot timer, one service-worker/cache recovery attempt, and translated recovery panel.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| What renders the UI? | Go templates and semantic HTML. | PART 16 |
| Where do page-specific visuals come from? | Shared theme classes and components. | PART 16 |
| What is in the header on `/server/preferences`? | Only the preferences link; that page provides its own theme control. | PART 30 |
| What does an online fetch failure mean? | The site is unavailable; it is not an offline state while `navigator.onLine` is true. | PART 16 |
| Which requests may the service worker cache? | Explicitly public, same-origin GET resources under the PART 16 cache contract. | PART 16 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Shared component` | A reusable semantic server-rendered page element defined by PART 16. |

## QUICK REFERENCE
- Keep complete functionality without JavaScript, preserve accessibility, use the exact shared template contracts, and report online failures accurately.

## CURRENT PART 16 CONTRACT
- Use only `common.css`, `components.css`, `public.css`, and the generated theme styles. Keep project CSS in cascade layers, use cataloged classes and shared tokens, and keep every class used by a template styled. Do not add gradients, glow, hover lift, `transition: all`, transforms in hover/focus rules, or hard-coded colors and dimensions outside the tokens layer.
- Use one page container and the page-kind layout from PART 16. CSS is mobile-first; page layout uses the `sm`, `md`, `lg`, and `xl` viewport breakpoints, while components inside cards use container queries. Keep labels wrapping at spaces and long values in their specified scroll or wrapping treatment.
- Reserve the fixed banner dock's space on `<body>` before paint whenever the server renders a banner; dynamic banners add the same class, and dismissing the last dock banner removes it. Add safe-area padding to surfaces that touch the screen edge.
- Keep `app.js` to the closed list, at no more than 600 shared-feature lines and 1,500 nonblank noncomment lines total. Declare each scoped page or component file in IDEA.md, load it through the requesting template after `app.js`, and keep it at or below 300 nonblank noncomment lines. Do not precache scoped files; the worker precaches `app.js` only.
- Project JavaScript never uses `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function`. Keep translations in server-rendered strings or data attributes. The template lint rejects inline styles, inline handlers, and executable inline scripts.
- The service worker only handles same-origin GET requests that are not API calls. Use network-first navigation, cache only explicitly public pages and allowlisted assets, key public page copies by the rendered theme/language/consent variant, and guarantee a real `Response` on every worker branch. Do not cache authenticated or form pages, redirects, errors, credentials, or scoped JavaScript.
- Every PWA enhancement is optional. Register the worker only in an installed app or for a declared push/sync feature; remove the app's old scoped worker and caches from ordinary tabs. Keep the PWA lifecycle script as the declared `static/js/components/pwa.js` component, and keep install instructions and its supported install button in Help `#install`.
- The UI gate parses every embedded project stylesheet and checks template classes, CSS tokens/layers, component selectors, template script/style rules, allowed JavaScript files, declarations, budgets, forbidden APIs, and literal translation keys against the default locale. Browser E2E checks cover no-JS use, responsive layouts, themes, direction, keyboard/focus, accessible contrast, and PWA recovery.

<!-- Refreshed against AI.md 0.0.202701010244 (2027-01-01). -->

---
For complete details, see AI.md PART 16
