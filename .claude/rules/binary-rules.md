# Binary Rules (PART 7, 8, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Enable CGO or require runtime files/dependencies beyond the explicitly documented overlay daemons; embed assets in the static binaries.
- Omit one of the required 8 OS/architecture targets or use a `-musl` suffix.
- Escalate for `--help`, `help`, or `--version`; make help depend on root/admin access.
- Hand-roll argument parsing, use compound toggle flags such as `--enable-feature`, ignore `NO_COLOR`, or print color when explicitly disabled.
- Omit the required companion `{project_name}-cli` client, or make the client dependent on the server implementation.
- Implement a GUI/TUI that breaks the specified display, accessibility, terminal, or no-JavaScript behavior.

## CRITICAL - ALWAYS DO

- Build a static server binary `{project_name}` and required client `{project_name}-cli`; embed templates, static assets, translations, and other runtime resources.
- Build linux, darwin, windows, and freebsd for amd64 and arm64; use exact binary names and release metadata rules.
- Support standard CLI flags and immediate, privilege-free help/version output; all command levels expose equivalent `help` output.
- Use stdlib `flag` or `pflag`/Cobra and the shared help layout; accept both `--flag value` and `--flag=value`.
- Honor `NO_COLOR`, terminal/display detection, `TERM=dumb`, and the AI.md color precedence.
- Keep client setup, resource-owner tokens, smart context, first-run wizard, translated output, and server compatibility per PART 32.

## KEY RULES SUMMARY

- Release builds are stripped with `-s -w`; development builds preserve symbols.
- `CommitID` is canonical build metadata; derive `BuildDate` from `BuildEpoch` as specified.
- Exit with documented POSIX/sysexits values; help/version exit 0 and signals use `128 + signal`.
- Resource-owner credentials are secrets: show metadata by default and reveal only through authenticated reveal actions.
- GUI/TUI/CLI modes must respect user terminal/display capability and `NO_COLOR`.

For complete details, see AI.md PART 7, 8, 32
