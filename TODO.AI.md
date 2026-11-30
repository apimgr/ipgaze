# Final Checklist Follow-up

## Alignment order

1. [ ] Re-audit all AI.md PARTs and server pages/docs against the current spec; resolve every finding.
2. [ ] Run final build, test, lint, container, and browser checks; commit, push, and confirm provider CI is green.
3. [ ] Run a separately initiated performance check for 500,000 idle
   connections and a 24-hour soak, recording latency, memory, goroutine, and
   connection results. Keep this outside bounded `make test`; `INCUS_TESTS=1`
   must not enable the soak.
