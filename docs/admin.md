# Server Administration

Server configuration for **ipgaze** remains file-only; there is no admin panel
or runtime configuration API. Backup restore is an offline CLI operation and
must run with the server stopped.

The CLI commands below are operator actions on the deployed service. Run them yourself on the target machine — not by AI.

## Overview

Configuration is merged from built-in defaults, `server.yml`, ordered
`server.d/*.yml` and `server.d/*.yaml` drop-ins, and credential-only
`secrets.yml`. Every-start environment variables and command-line flags have
higher precedence. The server watches these files and reloads settings that
support live changes. Settings bound at startup, such as the listen address
or port, require a restart; the health endpoint reports when a restart is
required. Old configuration keys and drop-in paths are not migrated; re-create
settings with the current keys and place drop-ins in `server.d/`.

## Configuration

Edit `server.yml` or add an override in a `server.d/` drop-in. Settings remain
in the file that supplies their effective value; credentials belong in
`secrets.yml`. Live-changeable settings take effect after the file is saved;
restart-required settings are applied after restarting the service. Init-only
environment variables seed configuration on first run and are ignored on
later starts.

See the [Configuration](configuration.md) reference for all available settings.

Database tables and allowed post-cutoff columns are applied automatically at
startup. Schema setup is idempotent. If a schema update cannot proceed, ipgaze
keeps the database intact, starts in maintenance mode, and retries database
initialization through its recovery checks. Review the server log entry naming
the failed schema statement before restarting.

## server.operator_token

On first run, ipgaze auto-generates an `adm_` operator token and writes it to
`secrets.yml`:

```yaml
server:
  operator_token: <shown-once-value>
```

This is the server-wide operator credential for protected operator operations.
The raw value is shown once at first startup; the maintenance token commands do
not display it. Owner tokens are separate credentials for resources visitors
create and for MCP access. Visitors can issue them from the public tokens page.

To replace the token, update its value in `secrets.yml` and restart the service.

## Offline Backup Restore

Run `ipgaze --maintenance restore <file>` with the server stopped. The
CLI verifies the archive before changing data and asks for confirmation. It
requires operator authorization unless the database has no user resources or
the command runs as root. Schema, generated-secret bookkeeping, seeded system
rows, rate-limit counters, and audit-log rows do not make it non-empty. An
encrypted `.tar.gz.enc` archive also requires its backup
password, separate from the operator token. Incremental archives require their
base archive alongside the uploaded archive.

Archives include `app_secrets.json` with every generated database secret and
rotation row, including when the primary database is remote. A local SQLite
database is archived as `db/server.db`. With any remote database driver, the
remote database and its derived SQLite mirror are excluded; back up the remote
database through its provider. A SQLite-source archive can seed an empty
remote database during restore, while an archive made from a remote database
does not replace existing remote application data. Restore validates and
imports secret rows according to the destination database's existing state.

## Email Maintenance

Configure SMTP under `notify.email` before using email features.
The maintenance test command sends a real test message to the configured
reply-to address, or to an explicit address. Its dry-run validates and renders
all built-in templates and any file overrides without contacting SMTP:

```bash
ipgaze --maintenance email test --dry-run
ipgaze --maintenance email test --to operator@example.net
```

Template overrides live in `{config_dir}/template/email/{name}.txt`. Each file
starts with `Subject: ...`, followed by a line containing `---`, then a plain
text body. Supported `{variable}` placeholders are validated by the dry-run;
an invalid override is reported and the embedded default remains active.

## Token Management (CLI)

The maintenance token commands support listing and revoking issued API tokens
by prefix. They do not rotate `server.operator_token`. Owner tokens are issued by
visitors; linked tokens can be created, revealed, rotated, renamed, expired,
and revoked from the tokens page. Token-management API mirrors require the
primary owner Bearer token.

```bash
ipgaze --maintenance token list
ipgaze --maintenance token revoke <prefix>
```

## Service Management

The service manager is detected automatically. With `sudo`, installation
creates a system service. Without elevation, Linux systemd and macOS launchd
create a service for the current user. Linux installations can also use
OpenRC, runit, SysVinit, or s6; BSD uses rc.d.
Without elevation, Windows creates a Task Scheduler task that starts the
server at the current user's logon. Linux OpenRC, runit, s6, and SysVinit,
and BSD rc.d have no per-user service manager and report manual-start guidance.
Incus/LXC system containers running systemd or OpenRC use system-service mode;
the server starts with the privileges needed for setup, then drops to its
dedicated service account.

!!! warning "Operator action"

    Service lifecycle commands affect the target machine. Run them yourself on that machine — not by AI.

```bash
# Install and start a system service
sudo ipgaze --service --install

# Install and start a per-user systemd service or LaunchAgent
ipgaze --service --install

# Show service operations and current service status
ipgaze --service --help

# Disable the service at startup (keeps configuration and data)
ipgaze --service --disable

# Uninstall the service
ipgaze --service --uninstall
```

For s6, run the service command with permission to update `/etc/s6/sv` and
the active scan directory. Installation links the service into the scan
directory and signals `s6-svscan` to rescan. Disable stops the service and
removes its scan-directory link while retaining its definition and data;
install again to re-enable and start it.

Uninstall asks for confirmation, stops and removes the service definition,
then deletes configuration and data. The executable remains and its path is
printed so it can be removed manually.

Back up before changing or replacing `server.yml`. The service lifecycle and
maintenance commands are also listed by `ipgaze --help` and the relevant
`--service --help` or `--maintenance --help` output.
