# TODO

- [ ] Refactor `src/db/schema.go` migrations into the PART 10 four-phase order
  (create tables, add columns, migrate data, then create indexes/views/triggers).
  The current legacy upgrade helpers combine schema additions with data rewrites;
  split them while preserving legacy data, cross-driver behavior, transactional
  safety, and degraded health behavior. Add a previous-release schema test that
  runs the migration twice and verifies all canonical columns and indexes.

- [ ] Complete external production capacity acceptance instrumentation in
  `tests/performance.sh` and `src/server/request_pool_test.go`: use bounded
  connection/probe workers, track live connections and successful probes
  through both phases, compare hold and soak p99 against a 1% target baseline,
  and collect server and generator CPU, memory, FD, thread/goroutine, and
  relevant kernel settings in the external report. Until then, these scripts
  are a preliminary generator and do not establish full PART 1 acceptance.
