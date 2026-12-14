#!/bin/sh
# RPM Improved — install everything, from nothing, in one command.
#
# What it does, in order: checks this machine can run it, fetches the
# compose file and environment template for one release, generates the
# three secrets that release needs, starts the five containers, and
# waits until the panel answers before telling you it worked.
#
# What it does NOT do: overwrite an existing .env, invent a domain
# name, or open a firewall. Run it again on the same directory and it
# keeps your configuration and upgrades the images.
#
#   ./install.sh                         newest release, ./rpm-improved
#   ./install.sh --version 0.5.0         a specific release
#   ./install.sh --dir /opt/rpm          somewhere else
#   ./install.sh --http-port 8080 --https-port 8443
#   ./install.sh --no-start              set it up, start it yourself
#
# POSIX sh on purpose: this is piped into whatever shell the reader
# has. `set -o pipefail` is not POSIX and dash rejects it outright, so
# it is asked for and ignored where it does not exist.
set -eu
(set -o pipefail) 2>/dev/null && set -o pipefail

REPO="alessiobravi/rpm_improved"
VERSION="latest"
DIR="rpm-improved"
DIR_GIVEN=0
HTTP_PORT=""
HTTPS_PORT=""
START=1

say()  { printf '  %s\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*" >&2; }
die()  { printf '\n  \033[31m✗\033[0m %s\n\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version)    VERSION="${2:?--version needs a value, e.g. 0.5.0}"; shift 2 ;;
    --dir)        DIR="${2:?--dir needs a path}"; DIR_GIVEN=1; shift 2 ;;
    --http-port)  HTTP_PORT="${2:?--http-port needs a number}"; shift 2 ;;
    --https-port) HTTPS_PORT="${2:?--https-port needs a number}"; shift 2 ;;
    --no-start)   START=0; shift ;;
    -h|--help)
      cat <<'USAGE'
  RPM Improved installer

    curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | sh

  Options (after `| sh -s --`):
    --version 0.5.0      a specific release instead of the newest
    --dir /opt/rpm       where to install (default ./rpm-improved)
    --http-port 8080     publish HTTP on another port
    --https-port 8443    publish HTTPS on another port
    --no-start           set it up, start it yourself
    --help               this

  Run it again in an existing installation to upgrade it: the .env is
  kept and the images are pulled afresh.
USAGE
      exit 0 ;;
    *)            die "unknown option: $1 — try --help" ;;
  esac
done

# Upgrading in place.
#
# Standing in an installation and running this again should upgrade
# THAT one, not make rpm-improved/rpm-improved underneath it. An
# existing compose.yaml and .env here is unambiguous enough to act on.
MODE="install"
if [ "$DIR_GIVEN" -eq 0 ] && [ -f compose.yaml ] && [ -f .env ]; then
  DIR="."
  MODE="upgrade"
fi

if [ "$MODE" = "upgrade" ]; then
  printf '\n  RPM Improved — upgrading this installation\n  =========================================\n\n'
else
  printf '\n  RPM Improved — installer\n  ========================\n\n'
fi

# ---------------------------------------------------------------- checks
#
# Everything that can stop this is checked before anything is written,
# so a failure leaves no half-installed directory behind.

command -v docker >/dev/null 2>&1 \
  || die "Docker is not installed. See https://docs.docker.com/engine/install/"
docker info >/dev/null 2>&1 \
  || die "Docker is installed but not responding. Is the daemon running, and may this user reach it?"
docker compose version >/dev/null 2>&1 \
  || die "The Docker Compose plugin is missing. 'docker-compose' (the old script) will not do: this needs 'docker compose'."
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo present), compose plugin present"

if command -v curl >/dev/null 2>&1; then GET="curl -fsSL"
elif command -v wget >/dev/null 2>&1; then GET="wget -qO-"
else die "Neither curl nor wget is installed; one of them is needed to fetch the release."
fi

command -v openssl >/dev/null 2>&1 \
  || die "openssl is needed to generate the encryption key. Install it, or write .env by hand from .env.example."

# A port already in use is the most common reason this fails after a
# long pull, so it is worth the few milliseconds to look first.
#
# This check exists only to turn a confusing failure into a clear one, so
# it must never refuse an install that would have worked. When it cannot
# tell, it says the port is free and lets Docker be the judge.
#
# BusyBox lsof -- which is the lsof on Alpine, and so on a great many
# Docker hosts -- ignores -i and -sTCP, prints every open file it can see
# and exits 0. Trusting its exit status made this refuse to install on
# every such machine, claiming port 80 was in use when nothing held it.
# So the port has to appear in the output, not merely in the arguments.
port_busy() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1$"
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | grep -qE "[:.]$1[[:space:]]*\(LISTEN\)$"
  else
    return 1
  fi
}
H="${HTTP_PORT:-80}"; S="${HTTPS_PORT:-443}"
# Only on a fresh install. An upgrade is expected to find these ports
# busy -- they are held by the installation being upgraded, by its own
# proxy, which is the whole point. Checking anyway meant every attempt
# to upgrade in place died at "port 80 is already in use", naming the
# installation as the thing blocking itself, and there was no route
# round it: the check ran before the directory was even read.
if [ "$MODE" = "upgrade" ] || { [ -f "$DIR/compose.yaml" ] && [ -f "$DIR/.env" ]; }; then
  say "ports $H and $S are already serving this installation"
else
  for p in "$H" "$S"; do
    if port_busy "$p"; then
      die "port $p is already in use. Pick others: ./install.sh --http-port 8080 --https-port 8443"
    fi
  done
  ok "ports $H and $S are free"
fi

# ---------------------------------------------------------------- fetch
#
# Downloaded and unpacked in a temporary directory FIRST, so a release
# that cannot be reached leaves nothing behind -- not even an empty
# directory for somebody to wonder about later.

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/$REPO/releases/latest/download/rpm-improved-deploy.tar.gz"
else
  URL="https://github.com/$REPO/releases/download/v${VERSION#v}/rpm-improved-deploy.tar.gz"
fi

say "fetching the $VERSION release…"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if ! $GET "$URL" > "$tmp/deploy.tar.gz" 2>/dev/null || [ ! -s "$tmp/deploy.tar.gz" ]; then
  die "could not download $URL
     A private repository or package will refuse here. Check the release exists and is public."
fi
tar -xzf "$tmp/deploy.tar.gz" -C "$tmp" || die "the downloaded archive is not readable."
[ -f "$tmp/compose.yaml" ] || die "the archive has no compose.yaml — it may be from an older release."

mkdir -p "$DIR"
cd "$DIR"
WORK="$(pwd)"
cp "$tmp/compose.yaml" compose.yaml
ok "compose.yaml written to $WORK"

# ---------------------------------------------------------- environment
#
# Secrets are generated here, once, and never printed. DATA_ENCRYPTION_KEY
# must decode to exactly 32 bytes; the database password is hex because
# it is interpolated into a URL, where base64's + and / do not survive.
if [ -f .env ]; then
  warn "a .env already exists here — keeping it, nothing was regenerated"
  warn "to start fresh, move it aside and run this again"
else
  cp "$tmp/.env.example" .env 2>/dev/null || die "the archive has no .env.example."
  set_var() {
    if grep -qE "^#? *$1=" .env; then
      sed -i.bak -E "s|^#? *$1=.*|$1=$2|" .env && rm -f .env.bak
    else
      printf '%s=%s\n' "$1" "$2" >> .env
    fi
  }
  set_var DATA_ENCRYPTION_KEY "$(openssl rand -base64 32)"
  set_var DB_PASSWORD         "$(openssl rand -hex 24)"
  # CrowdSec will not accept a bouncer it has not been told about, and
  # the control plane cannot poll decisions without one. Generated here
  # so an installation has working IP reputation without a second setup
  # step, and registered once so replacing the container does not
  # re-roll what every proxy is already using.
  CS_KEY="$(openssl rand -hex 24)"
  AS_KEY="$(openssl rand -hex 24)"
  set_var RPM_CROWDSEC_BOUNCER_KEY "$CS_KEY"
  set_var APPSEC_BOUNCER_KEY       "$AS_KEY"
  set_var BOUNCER_KEYS "rpm-proxy:$CS_KEY rpm-appsec:$AS_KEY"
  # And the machine account the panel logs in as, without which its
  # CrowdSec screens can read decisions but not add or remove them.
  CS_MACHINE_PW="$(openssl rand -hex 24)"
  set_var RPM_CROWDSEC_MACHINE  "rpm-core"
  set_var RPM_CROWDSEC_PASSWORD "$CS_MACHINE_PW"
  set_var MACHINES "rpm-core:$CS_MACHINE_PW"
  set_var RPM_BACKUP_PASSPHRASE "$(openssl rand -hex 24)"
  [ "$VERSION" != "latest" ] && set_var RPM_VERSION "${VERSION#v}"
  [ -n "$HTTP_PORT" ]  && set_var PROXY_HTTP_PORT  "$HTTP_PORT"
  [ -n "$HTTPS_PORT" ] && set_var PROXY_HTTPS_PORT "$HTTPS_PORT"
  chmod 600 .env
  ok "secrets generated and written to .env (mode 600, never printed)"
fi

if [ "$START" -eq 0 ]; then
  printf '\n  Set up, not started. From %s:\n\n    docker compose up -d\n\n' "$WORK"
  exit 0
fi

# ---------------------------------------------------------------- start
say "pulling images (this is the slow part)…"
docker compose pull --quiet 2>/dev/null || docker compose pull \
  || die "could not pull the images.
     If the packages are private, 'docker login ghcr.io' first."
ok "images pulled"

say "starting…"
docker compose up -d >/dev/null 2>&1 || die "containers failed to start. 'docker compose logs' will say why."

# Waiting is the difference between "it started" and "it works": the
# database migrates on first boot, so the panel answers a little after
# the containers are up.
# The panel is published on loopback, not on 80: port 80 belongs to the
# sites this proxies, and nginx answers 404 there until a host is
# configured. Probing 80 reported failure on a perfectly good install.
PANEL_PORT="$(grep -E '^RPM_PANEL_PORT=' .env 2>/dev/null | cut -d= -f2- || true)"
PANEL_PORT="${PANEL_PORT:-81}"
say "waiting for the panel…"
i=0
while [ "$i" -lt 60 ]; do
  if $GET "http://127.0.0.1:$PANEL_PORT/api/v1/health" >/dev/null 2>&1; then
    ok "the panel is answering"
    break
  fi
  i=$((i + 1))
  if [ "$i" -eq 60 ]; then
    # Do not call this an installation. It was reported as one once,
    # with the panel dead and the database refusing the password, and
    # the only clue was a yellow line above the word "Installed."
    printf '\n'
    warn "the panel never answered."
    printf '  The installation is NOT working. What it says is usually enough:\n\n'
    printf '      cd %s && docker compose logs rpm-core\n\n' "$WORK"
    if docker volume ls --format '{{.Name}}' 2>/dev/null | grep -q '^rpm_pgdata$'; then
      printf '  A database volume from an earlier install is still here.\n'
      printf '  A new install generates a new password, and the old volume\n'
      printf '  keeps the old one, so the two cannot agree. Keep the data and\n'
      printf '  restore its .env, or drop it and start clean:\n\n'
      printf '      cd %s && docker compose down -v\n\n' "$WORK"
    fi
    exit 1
  fi
  sleep 1
done

if [ "$MODE" = "upgrade" ]; then
  printf '\n  \033[32mUpgraded.\033[0m\n\n'
  say "Running $(grep -E '^RPM_VERSION=' .env | cut -d= -f2- || echo 'the configured version')."
  say "Your .env, database and certificates were left alone."
  printf '\n'
  exit 0
fi

printf '\n  \033[32mInstalled.\033[0m\n\n'
say "The panel is on 127.0.0.1:$PANEL_PORT — loopback, not the open internet."
say "From your own machine:"
printf '\n      ssh -N -L 8080:127.0.0.1:%s %s@%s\n\n' "$PANEL_PORT" "$(id -un)" "$(hostname)"
say "then open  http://127.0.0.1:8080/  and create the first administrator."
say "It owns the installation."
say "Ports $H and $S serve the sites you proxy, not the panel:"
say "opening them before you configure a site answers 404."
printf '\n'
say "To give the panel a permanent address, publish it like any other"
say "site once you are signed in: Proxy Hosts -> New, your domain,"
say "forwarding to  rpm-core  port  8081  over http, then Apply. Give"
say "it a certificate and an access list before you rely on it."
say "Set RPM_UNBLOCK_FORM=true and RPM_UNBLOCK_URL in .env if you want"
say "a refused visitor to be able to ask for a review."
say "docs/INSTALL.md has the whole path."
printf '\n'
say "Back up $WORK/.env somewhere else, today."
say "DATA_ENCRYPTION_KEY in it opens every certificate key and stored"
say "credential in the database. Lose it and they cannot be read back —"
say "and a backup holding both the key and the database protects neither."
printf '\n'
