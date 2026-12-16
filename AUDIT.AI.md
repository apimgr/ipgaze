# Project Audit

Started: 2026-12-16

## Pass 1: Security
- [ ] Frontend: dark-theme danger controls used white text on the pale error fill, below the required contrast; use the dark `--color-on-error` token.

## Pass 2: Code Quality
- [ ] Frontend JavaScript: an unused second-party `static/js/tracking.js` duplicated the required generated `/server/tracking.js` implementation and was outside the closed static JS list; remove the dead asset.

## Pass 3: Logic
- [ ] Frontend CSS: the busy spinner replaced the global reduced-motion duration with a 2.4-second animation; remove the override so reduced-motion users receive the global near-zero animation duration.

## Pass 4: Documentation
- [ ] Frontend browser coverage: homepage tests did not assert the required 1px title, lead and main-action center alignment; add the assertion to the responsive matrix.

## Pass 5: Spec Compliance
- [ ] Frontend CSS: a `max-width` breakpoint violated the named mobile-first breakpoint rule; make mobile styles the base and restore desktop styles at `md`.
- [ ] Frontend CSS: literal dimensions and durations outside the tokens layer violated the CSS token rule; replace them with existing or documented tokens.
- [ ] Frontend CSS: shared button styles diverged from the canonical button definitions, including danger foreground/background roles; use the canonical variants.
- [ ] Preferences tokens page: the desktop linked-token aside used implicit equal-width columns instead of the required fixed aside width token.
- [ ] Homepage: hero title, description and main action were not centered together; center the hero and lead block.

## Pass 6: Code Flow Trace

## Completed
