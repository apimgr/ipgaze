# TODO

- [ ] Resolve the PART 11 response-time parity write requirement for token
  checks. AI.md requires one write row for each successful and failed check;
  IDEA.md rules out login sessions. Define a bounded, non-session write for
  both outcomes without weakening failed-auth throttling or audit behavior,
  then add persistence and timing tests.
