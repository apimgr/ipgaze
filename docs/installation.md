# Installation

Complete guide for installing **ipgaze** on various platforms.

## Docker (Recommended)

The easiest way to run ipgaze is with Docker.

### Docker Compose

Keep the Compose file and persistent volumes outside the source checkout. This
example uses a dedicated deployment directory:

```bash
DEPLOY_DIR="$HOME/ipgaze-deployment"
mkdir -p "$DEPLOY_DIR"
curl -q -LSsf -o "$DEPLOY_DIR/docker-compose.yml" \
  https://raw.githubusercontent.com/apimgr/ipgaze/main/docker/docker-compose.yml

# Start service
cd "$DEPLOY_DIR"
# Compose selects an unused host port in the 64xxx range.
# Set IPGAZE_HOST_PORT to an unused 64xxx port to choose it explicitly.
# export IPGAZE_HOST_PORT=64231
docker compose up -d

# Show the selected address; the published port is bound to the Docker bridge.
docker compose port ipgaze 80
```

ipgaze creates and owns everything under `/config` and `/data` itself on
first run — no manual directory creation or permission fixing needed.

### Docker Run

Use the production Compose workflow above for the required free 64xxx host
port selection and Docker bridge binding. The standalone image listens on
container port `80`; a direct `docker run` deployment needs an explicitly
selected unused host port.

## Binary Installation

These are end-user deployment instructions for the target machine. Run them yourself on that machine — not by AI.

### Linux (AMD64)

```bash
# Download
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-linux-amd64

# Make executable
chmod +x ipgaze

# Move to PATH
sudo mv ipgaze /usr/local/bin/

# Verify
ipgaze --version
```

### Linux (ARM64)

```bash
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-linux-arm64
chmod +x ipgaze
sudo mv ipgaze /usr/local/bin/
```

### macOS (Darwin)

```bash
# Intel
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-darwin-amd64

# Apple Silicon
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-darwin-arm64

chmod +x ipgaze
sudo mv ipgaze /usr/local/bin/
```

### Windows

Download the appropriate binary from the [releases page](https://github.com/apimgr/ipgaze/releases):

- `ipgaze-windows-amd64.exe` (Intel/AMD)
- `ipgaze-windows-arm64.exe` (ARM)

### FreeBSD

```bash
# AMD64
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-freebsd-amd64

# ARM64
curl -q -LSsf -o ipgaze \
  https://github.com/apimgr/ipgaze/releases/latest/download/ipgaze-freebsd-arm64

chmod +x ipgaze
```

## System Service

The service command detects the active service manager and installs, enables,
and starts ipgaze. On Linux, systemd, OpenRC, runit, SysVinit, and s6
are supported; macOS uses launchd, and BSD uses rc.d. Run with `sudo` to
install a system service. Without elevation, Linux systemd and macOS launchd
install a service for the current user, and Windows creates a Task Scheduler
task for the current user's logon. Linux OpenRC, runit, s6, and SysVinit, and
BSD rc.d do not provide a per-user service; the command prints manual-start
guidance and exits successfully:

!!! warning "Operator action"

    Service installation changes the target machine. Run it yourself on that machine — not by AI.

Incus/LXC system containers that run systemd or OpenRC use the same system
service flow as a local machine. The server performs its privileged setup and then runs
as its dedicated service account.

```bash
# System service
sudo ipgaze --service --install
sudo ipgaze --service --help

# Per-user service (Linux systemd, macOS launchd, or Windows Task Scheduler)
ipgaze --service --install
ipgaze --service --help
```

For s6, run the install command with permission to write `/etc/s6/sv` and
the active scan directory. The installer reads the scan directory from the
running `s6-svscan` command line, falling back to `/run/service` when it
cannot read it. Installation links and starts the service by signaling the
scanner to rescan.

On Windows, use an Administrator PowerShell session to register and start a
Windows Service Control Manager service:

```powershell
# AMD64
.\ipgaze-windows-amd64.exe --service --install
.\ipgaze-windows-amd64.exe --service --help

# ARM64
.\ipgaze-windows-arm64.exe --service --install
.\ipgaze-windows-arm64.exe --service --help
```

Use `ipgaze --service --help` to see the available service operations and
current service status. The application reads its settings from `server.yml`;
do not edit the service unit to configure the application. Uninstall prompts
before deleting configuration and data. It keeps the executable in place and
prints its path for manual removal.

## Build from Source

### Prerequisites

- Docker (required for builds)
- Make

### Build

```bash
git clone https://github.com/apimgr/ipgaze.git
cd ipgaze
make build
```

Debug binaries for the local platform and all eight supported platforms are output to `$PROJECT_TMP_DIR/go/bin/`.

### Build All Platforms

```bash
make build
```

Builds for all eight supported platforms:

- linux-amd64, linux-arm64
- darwin-amd64, darwin-arm64
- windows-amd64, windows-arm64
- freebsd-amd64, freebsd-arm64

To create checksummed release archives after building, run `make release`.

## Verify Installation

```bash
# Check version
ipgaze --version

# Start server
ipgaze --address 0.0.0.0 --port 64580

# Test (in another terminal)
curl -q -LSsf http://localhost:64580/
```

## Next Steps

- [Configuration](configuration.md) - Configure ipgaze for your environment
- [CLI Reference](cli.md) - All command-line options
- [Server Administration](admin.md) - File-based configuration
