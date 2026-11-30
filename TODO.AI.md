# Final Checklist Follow-up

## Alignment order

1. [ ] Complete recoverable schema migration handling and mark the database health check degraded when non-duplicate `ALTER TABLE ADD COLUMN` operations fail.
2. [ ] Implement self-healing attempt limits, exhaustion state/audit/notification, restart recovery notification, and the embedded `maintenance_recovered` email template.
3. [ ] Finish encrypted legacy DNS credential migration and test source/backup preservation, collision validation, and degraded health.
4. [ ] Re-audit all AI.md PARTs and server pages/docs against the current spec; resolve every finding.
5. [ ] Run final build, test, lint, container, and browser checks; commit, push, and confirm provider CI is green.
6. [ ] Run a separately initiated performance check for 500,000 idle
   connections and a 24-hour soak, recording latency, memory, goroutine, and
   connection results. Keep this outside bounded `make test`; `INCUS_TESTS=1`
   must not enable the soak.
