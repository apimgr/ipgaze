# TODO

- [ ] Complete external production capacity acceptance instrumentation in
  `tests/performance.sh` and `src/server/request_pool_test.go`: use bounded
  connection/probe workers, track live connections and successful probes
  through both phases, compare hold and soak p99 against a 1% target baseline,
  and collect server and generator CPU, memory, FD, thread/goroutine, and
  relevant kernel settings in the external report. Until then, these scripts
  are a preliminary generator and do not establish full PART 1 acceptance.
