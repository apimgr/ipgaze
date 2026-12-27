# CLI Reference

Command-line interface reference for **ipgaze** server and client binaries.

Examples show commands for operators using installed binaries. Run them yourself on the target machine — not by AI.

## Server Binary

The main `ipgaze` binary runs the IP lookup server.

### Usage

```bash
ipgaze [flags]
```

### Commands

| Command | Description |
|---------|-------------|
| `--shell completions` | Generate shell completions |
| `--shell init` | Initialize shell integration |
| `--maintenance backup [file] [--include-ssl] [--include-data]` | Create and verify a timestamped full archive; SSL keys and the full data directory are excluded unless requested |
| `--maintenance backup test` | Dry-run restore the backup set and verify the encrypted PGP key decrypts |
| `--maintenance restore <file>` | Restore a backup archive |
| `--maintenance update` | Install the latest binary |
| `--maintenance mode [production\|development]` | Show or change maintenance mode |
| `--maintenance setup` | Run first-time setup |
| `--maintenance pgp <action>` | Manage the server PGP keypair (`generate`, `rotate`, `publish`, `export`, `import`, `delete`) |
| `--maintenance secret rotate <name>` | Rotate `installation_secret` or `encryption_key` |
| `--maintenance security list [--status <status>]` | List report IDs and non-identifying triage metadata |
| `--maintenance security show <tracking-id>` | Show non-identifying metadata for one report |
| `--maintenance security export <tracking-id> [--output FILE]` | Export only the stored encrypted notification payload; default file permissions are `0600`, and `--output -` writes the ciphertext to stdout |
| `--maintenance security update <tracking-id> [--status STATUS] [--comment TEXT] [--disclosure-date YYYY-MM-DD] [--severity LEVEL] [--cve CVE-ID]` | Update report status, researcher-visible comment, expected disclosure date, severity, or CVE assignment |
| `--maintenance security adopt-legacy` | One-time manual pre-start rebuild of a pre-template security report table |
| `--maintenance token list\|revoke` | List or revoke issued API tokens by prefix (operator authorization required) |
| `--maintenance data export --owner <prefix> [--output FILE]` | Write the owner's JSON data export (`0600` by default; `--output -` writes to stdout) |
| `--maintenance data delete --owner <prefix> [--yes]` | Delete that owner's tokens and data in one transaction; confirmation requires the owner ID unless `--yes` is supplied |
| `--maintenance compliance report` | Print standards/settings, owner/token/report counts, recent compliance events, last backup time, and audit integrity |
| `--maintenance scheduler list` | List scheduled tasks and their persisted state (operator authorization required) |
| `--maintenance scheduler show <id>` | Show one task's schedule, status, and run counts |
| `--maintenance scheduler run <id>` | Run an enabled task immediately in the CLI process under the shared task lock |
| `--maintenance scheduler enable <id>` / `--maintenance scheduler disable <id>` | Enable or disable a skippable task; updates the file supplying the setting and live state |
| `--maintenance scheduler history <id>` | Show recent persisted runs and results |

| `--maintenance email test [--to ADDRESS]` | Send an authenticated SMTP test email; `--dry-run` previews and validates configured templates without sending |
| `--maintenance tor <status|validate|restart|regenerate|vanity|import-keys>` | Inspect or manage the running Tor hidden service through its loopback-only control channel |
| `--shell --help` | Show shell integration usage and supported shells |

`security adopt-legacy` requires operator authorization, a verified database
backup, and a stopped service. Type `BACKUP VERIFIED` when prompted. It maps
`encrypted_body` → `body_enc`, `encryption` → `body_alg`,
`affected_component` → `component`, `credit_preference` → `credit_pref`,
`maintainer_comment` → `researcher_comment`, `access_token_hash` → `token_hash`,
and `last_access_day` → `token_last_used`. Legacy statuses `Received`,
`Triaged`, `Confirmed`, `Patching`, `Disclosed`, and `Won't Fix` map to
`received`, `triaged`, `confirmed`, `patching`, `disclosed`, and `wont_fix`.
Credit choices `real_name`, `handle`, `anonymous`, and `no` map to `name`,
`handle`, `anon`, and `no`. The command preserves the encrypted body and never
tries to reverse legacy security ID HMACs. MySQL/MariaDB retains the original
table with an `_adopted` suffix for manual review and removal.
Adoption refuses ambiguous legacy/canonical table pairs, unexpected incoming
foreign keys, unexpected or incomplete legacy schemas, invalid status/credit
values, unparseable creation dates, and credit names over 100 Unicode
characters. Prior `enc:v1:` credit values are decoded with the configured
encryption key; if one cannot be decrypted, adoption stops before the swap.
Report body ciphertext is copied unchanged. Adoption validates and counts copied rows
before swapping; a failed pre-swap check leaves the legacy table in place.

Programmable completions are available for bash, zsh, fish, PowerShell, and
pwsh. Requests for sh, dash, or ksh return exit code 2. The `--shell init`
command remains safe in those shells and prints a comment instead of trying to
load a completion function.

Scheduled backups create a verified full backup and a cumulative daily
incremental. An incremental restore requires its referenced full backup in the
same directory. Hourly incremental backups are disabled by default; see
[configuration](configuration.md#backups).

Scheduler maintenance commands require root/administrator access or a valid
operator token. `scheduler run` builds the registered task context in the CLI
process, takes the same persisted lock used by the server, records its result
in `server.db`, and does not require the server to be running. Required tasks
cannot be disabled. Task schedules, timezone, and catch-up window are
configured under `scheduler`; see the
[configuration guide](configuration.md#scheduler).

### Flags

Only `-h` (help) and `-v` (version) have short forms.

| Flag | Description | Default |
|------|-------------|---------|
| `-h`, `--help` | Show top-level help | - |
| `-v`, `--version` | Show version | - |
| `--status` | Print the JSON health report to stdout; healthy exits `0`, degraded/unhealthy exits `1` with a reason on stderr. Uses the HTTP listener or HTTPS for a single TLS listener. The persisted update result is read-only and never triggers a network request. | - |
| `--mode {production\|development\|debug}` | Application mode; `debug` is a distinct mode that enables debug output unless overridden | `production` |
| `--config DIR` | Config directory | - |
| `--data DIR` | Data directory | - |
| `--cache DIR` | Cache directory | - |
| `--log DIR` | Log directory | - |
| `--backup DIR` | Backup directory | - |
| `--pid FILE` | PID file path | - |
| `--address ADDR` | Listen address; `[::]` is dual-stack, with an IPv4-only fallback when the kernel has no IPv6 | `[::]` |
| `--port PORT` | Listen port | random `64xxx` (`80` in container) |
| `--baseurl PATH` | URL path prefix | `/` |
| `--daemon` | Run as daemon (detach from terminal) | `false` |
| `--debug` | Enable debug mode | `false` |
| `--color {auto\|on\|off}` | Color output on a TTY; pipes and files remain plain. `off` disables color; `on` may enable color on `TERM=dumb`, but never terminal controls or emoji. Any truthy/falsey value is accepted, except a non-empty `NO_COLOR` always disables color and emoji. | `auto` |
| `--lang CODE` | Language for output | `auto` |
| `--service CMD` | Service management (`--service --help` for details) | - |
| `--maintenance CMD` | Maintenance operations; `backup` accepts `--include-ssl` and `--include-data` opt-ins (`--maintenance --help` for details) | - |
| `--update [CMD]` | Check/perform updates (`--update --help` for details) | - |
| `--shell --help` | Show shell integration help | - |

Reverse DNS hostname lookup is a server feature. Port reachability testing is
available to the client with `port-check PORT`; it checks whether the server
can reach that TCP port on the requester's IP address.

### Examples

```bash
# Start with defaults
ipgaze

# Custom port
ipgaze --port 9090

# With custom data directory
ipgaze --port 64580 --data /var/lib/ipgaze

# Debug mode with colors
ipgaze --debug --color on

# Run as daemon
ipgaze --port 64580 --daemon --pid /var/run/ipgaze.pid
```

### Version Output

```bash
$ ipgaze --version
ipgaze 1.0.0
Built: {build_date}
Go: {go_version}
OS/Arch: linux/amd64
```

Format: `{binary} {version}`, then `Built:`, `Go:` and `OS/Arch:` lines.

### Shell Completions

Generate completions for your shell:

```bash
# Bash
ipgaze --shell completions bash > /etc/bash_completion.d/ipgaze

# Zsh
ipgaze --shell completions zsh > ~/.zsh/completions/_ipgaze

# Fish
ipgaze --shell completions fish > ~/.config/fish/completions/ipgaze.fish
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `NO_COLOR` | Disable colored output (per no-color.org) |
| `PORT` | Listen port on every start; precedence: `--port`, `PORT`, early config peek, default |
| `LISTEN` | Listen address on every start; precedence: `--address`, `LISTEN`, early config peek, default |
| `CONFIG_DIR` | Configuration directory on every start; overridden by `--config` |
| `DATA_DIR` | Data directory on every start; overridden by `--data` |
| `MODE` | Runtime mode (`production`, `development`, or `debug`) |
| `DEBUG` | Enable debug endpoints/output when truthy |

```bash
# Disable colors
NO_COLOR=1 ipgaze

# Custom port via environment
PORT=9090 ipgaze
```

The complete server environment-variable reference, including the distinction
between every-start, command-scoped, and first-run-only values, is in the
[configuration guide](configuration.md#environment-variables).

## Client Binary

The `ipgaze-cli` binary is a command-line client for IP lookups and TCP port
reachability checks.

The default release binary is statically linked and supports the TUI. Optional
`ipgaze-cli-gui-*` artifacts are separate desktop builds; they are dynamically
linked, and Linux builds require the loader used by their toolchain.

### Usage

```bash
ipgaze-cli [flags] [ip]
ipgaze-cli [command]
```

### Commands

| Command | Description |
|---------|-------------|
| `--shell completions` | Shell integration: print completions |
| `--shell init` | Shell integration: print init command |
| `--update check` | Check for updates |
| `--update yes` | Download and install update |
| `port-check PORT` | Check whether the server can reach a TCP port on your IP address |

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-h`, `--help` | Show this help message | - |
| `-v`, `--version` | Show version information | - |
| `--server URL` | Server URL to query | - |
| `--token TOKEN` | API token for authenticated operations | - |
| `--token-file FILE` | Read an API token from a file | - |
| `--format FORMAT` | Output format: `table`, `json`, `plain` | `table` |
| `--field NAME` | Output specific field only | - |
| `--lang CODE` | Language for output | `auto` |
| `--color MODE` | Color output: `auto` or any truthy/falsey value (`on`/`off` shown in help) | `auto` |
| `--debug` | Enable debug output | `false` |
| `--shell CMD` | Shell integration: `completions`, `init` | - |
| `--update CMD` | Auto-update: `check`, `yes` | - |

Fields: `ip`, `country`, `country-iso`, `city`, `region`, `asn`,
`asn-org`, `latitude`, `longitude`, `timezone`, `postal-code`.

### Examples

```bash
# Get your IP
ipgaze-cli

# Lookup specific IP
ipgaze-cli 8.8.8.8

# Full JSON output
ipgaze-cli --format json

# Country only
ipgaze-cli --field country

# Check TCP port reachability from the server to your IP address
ipgaze-cli port-check 443

# Use custom server
ipgaze-cli --server https://ip.example.com

# Check for updates
ipgaze-cli --update check
```

### Client Environment Variables

The client reads exactly these environment variables; there is no generic
`IPGAZE_*` mapping. Flags override environment variables, which override
`cli.yml` values, which override compiled defaults.

| Variable | Config key |
|----------|------------|
| `IPGAZE_SERVER_PRIMARY` | `server.primary` |
| `IPGAZE_SERVER_TIMEOUT` | `server.timeout` |
| `IPGAZE_TOKEN` | `auth.token` (never saved to `cli.yml`) |
| `IPGAZE_OUTPUT_FORMAT` | `output.format` |
| `IPGAZE_OUTPUT_COLOR` | `output.color` |
| `IPGAZE_OUTPUT_EMOJI` | `output.emoji` |
| `IPGAZE_DEBUG` | `debug` |

### Configuration File

Client configuration is stored at `~/.config/apimgr/ipgaze/cli.yml`:

```yaml
server:
  primary: "https://YOUR_SERVER"

output:
  format: table
  color: auto
  pager: auto

cache:
  enabled: true
  ttl: 5m
  max_size: 100MB
```

Long CLI results use `less` or `more` when `output.pager` is `always`. The
default `auto` mode pages only long output in an interactive terminal; `never`
always writes directly. Successful API responses are cached under the user's
client cache directory for `cache.ttl`, up to `cache.max_size`. Set
`cache.enabled: false` to disable response caching.

### First-Run Wizard

On first run, the client prompts for configuration in the available GUI or TUI. In a non-interactive session without a command, it prints usage and exits with code 2; set `server.primary` in `cli.yml` or provide a command. Commands continue to work in headless sessions.

In an interactive terminal, the client prompts for configuration:

```bash
$ ipgaze-cli
Welcome to ipgaze CLI!

Enter server URL [/]: https://ip.example.com
Save configuration? [Y/n]: y

Configuration saved to ~/.config/apimgr/ipgaze/cli.yml
```

The client then opens its normal interactive mode. In a headless session, no setup wizard runs; the client prints usage and asks you to set `server.primary` in `cli.yml` or provide a command.

## Client Binary Distribution

The server serves operator-provisioned client release artifacts from
`{data_dir}/cli/`. Copy the platform binaries plus `version.txt` and
`sha256.txt` from a release into that directory. The server validates each
binary against its listed SHA-256 before advertising it through
`/api/autodiscover`; unmatched or missing artifacts are not offered to clients.
The default directory and optional download authentication are configured in
`server.yml` or a `server.d/` drop-in under `cli.binary_download` (see the
[configuration guide](configuration.md#cli-release-distribution)).

The client checks `/api/autodiscover` at startup and supports explicit update
commands:

```bash
ipgaze-cli --update check
ipgaze-cli --update yes
```

Downloads use HTTPS, verify SHA-256 before installation, replace the executable
atomically, and re-exec the original command.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Invalid arguments |
| 65 | Invalid input data |
| 66 | Requested resource not found |
| 69 | Server connection unavailable |
| 77 | Authentication or permission error |
| 78 | Configuration error |

## Signals

The server handles these signals:

| Signal | Action |
|--------|--------|
| `SIGTERM` | Graceful shutdown |
| `SIGINT` | Graceful shutdown (Ctrl+C) |
| `SIGQUIT` | Graceful shutdown (Ctrl+\) |
| `SIGHUP` | Ignored; configuration reloads when watched files change |
| `SIGUSR1` | Reload GeoIP databases |
