# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add inline styles, inline event handlers, gratuitous JavaScript, or JS-only core flows.
- Never make a page invent its own header, footer, shell, or component styling.
- Never use an unlabelled form control, inaccessible icon control, or color-only status.
- Never link to a prohibited contact route, expose raw operator content without sanitizing it, or place credentials in HTML attributes.
- Never replace `<body>` during client recovery or label a failed response offline when `navigator.onLine` is true.
- Never cache personalized HTML or keep offline string caches across app build versions.

## CRITICAL - ALWAYS DO
- Use server-rendered semantic HTML, the shared shell, theme tokens, shared components, and project facts sourced from IDEA.md.
- Give every page one `<main>`, one `<h1>`, labelled cards, accessible focus, and responsive layouts.
- Build no-JS POST/redirect flows first; JavaScript only enhances them.
- Use the shared header/footer, correct navigation placement, skip links, and localized strings.
- Keep theme, language, and app preference cookies HttpOnly and server-written only after Preferences consent; JavaScript never reads or writes them.
- Let the server own consent and banner-dismissal cookies. Their JavaScript enhancements submit the same forms and update the page only after a successful server response.
- The theme enhancement must detect the server's consent-required redirect before changing the current page's theme class.
- Verify both themes, keyboard use, mobile layout, and contrast requirements.
- Keep boot recovery inside the existing `<main>` so the shared skip links, header, navigation, banner dock, footer, and other shell partials remain intact.
- Version offline-string caches with the service-worker build and delete older app caches during activation.

## KEY DECISIONS
| Question | Answer | Spec Reference |
|---|---|---|
| What renders the UI? | Go templates and semantic HTML. | PART 16 |
| Where do page-specific visuals come from? | Shared theme classes and components. | PART 16 |
| What is in the header on `/server/preferences`? | Only the preferences link; that page provides its own theme control. | PART 30 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `Shared component` | A reusable semantic server-rendered page element defined by PART 16. |

## QUICK REFERENCE
- Keep complete functionality without JavaScript, preserve accessibility, and use shared components and theme tokens.

---
For complete details, see AI.md PART 16
