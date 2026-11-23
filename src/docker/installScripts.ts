/**
 * Docker Engine installation for Ubuntu 22.04 / 24.04, following Docker's official apt repository method
 * (https://docs.docker.com/engine/install/ubuntu/). Nothing here runs without an explicit, confirmed approval.
 *
 *  - INSTALL_CHECK_SCRIPT: read-only requirements check (no sudo, no writes).
 *  - INSTALL_LAUNCH_SCRIPT: runs as root ONLY after approval. Creates /opt/baron/jobs/<id>/, writes the installer there and
 *    starts it detached (systemd-run, or setsid/nohup fallback) so it survives an SSH disconnect. The installer itself:
 *      * refuses if Docker is already installed (never reinstalls or reconfigures an existing Docker)
 *      * refuses if conflicting packages are present (never removes packages on its own)
 *      * refuses on unsupported OS versions
 *      * verifies the Docker repository signing key fingerprint before trusting it
 */

/** Docker Inc. release signing key (docs.docker.com). */
export const DOCKER_GPG_FINGERPRINT = '9DC858229FC7DD38854AE2D88D81803C0EBFCD88';

export const CONFLICTING_PACKAGES = ['docker.io', 'docker-doc', 'docker-compose', 'docker-compose-v2', 'podman-docker', 'containerd', 'runc'];

export const INSTALL_PACKAGES = ['docker-ce', 'docker-ce-cli', 'containerd.io', 'docker-buildx-plugin', 'docker-compose-plugin'];

export const INSTALL_CHECK_SCRIPT = String.raw`set -u
export LC_ALL=C
M='@@BARON@@'
sec() { n="$1"; shift; printf '%s begin %s\n' "$M" "$n"; timeout 20 "$@" 2>&1; rc=$?; printf '\n%s end %s %s\n' "$M" "$n" "$rc"; }
sec os cat /etc/os-release
sec arch dpkg --print-architecture
sec id id
sec docker sh -c "command -v docker"
sec pkgs dpkg-query -W -f '${"${Package}"} ${"${db:Status-Status}"}\n' ${CONFLICTING_PACKAGES.join(' ')} docker-ce
sec systemd_run sh -c "command -v systemd-run"
sec tools sh -c "command -v curl; command -v gpg"
sec reach bash -c "</dev/tcp/download.docker.com/443"
sec disk df -PB1 /var/lib /
sec locks sh -c "pgrep -a -x 'apt|apt-get|dpkg|unattended-upgr' || true"
`;

/** The installer that runs inside the detached job (as root). */
export const INSTALLER_BODY = String.raw`#!/bin/bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
DIR="$(cd "$(dirname "$0")" && pwd)"
SSH_USER="$1"; ADD_GROUP="$2"
finish() { rc=$?; echo "$rc" > "$DIR/exit_code"; if [ "$rc" = 0 ]; then echo done > "$DIR/status"; else echo failed > "$DIR/status"; fi; echo "== finished with exit code $rc"; }
trap finish EXIT
umask 022
echo running > "$DIR/status"
step() { echo; echo "== STEP $1"; }

step "1/8 checks"
. /etc/os-release
if [ "$ID" != ubuntu ] || { [ "$VERSION_ID" != 22.04 ] && [ "$VERSION_ID" != 24.04 ]; }; then
  echo "Unsupported OS: $PRETTY_NAME (supported: Ubuntu 22.04 / 24.04). Nothing was changed."; exit 10
fi
if command -v docker >/dev/null 2>&1; then
  echo "Docker is already installed ($(command -v docker)). Baron does not reinstall or reconfigure it. Nothing was changed."; exit 11
fi
conflicts=""
for p in ${CONFLICTING_PACKAGES.join(' ')}; do
  if dpkg-query -W -f '${"${db:Status-Status}"}' "$p" 2>/dev/null | grep -q '^installed$'; then conflicts="$conflicts $p"; fi
done
if [ -n "$conflicts" ]; then
  echo "Conflicting packages installed:$conflicts"
  echo "Baron does not remove packages automatically. Remove them yourself after review, then retry. Nothing was changed."; exit 12
fi

step "2/8 wait for apt/dpkg locks"
for i in $(seq 1 60); do
  if ! pgrep -x 'apt|apt-get|dpkg|unattended-upgr' >/dev/null; then break; fi
  echo "another package operation is running; waiting ($i/60)"; sleep 5
done

step "3/8 apt-get update + prerequisites"
apt-get update
apt-get install -y ca-certificates curl gnupg

step "4/8 download and verify Docker signing key"
tmpkey="$(mktemp)"
curl -fsSL --proto '=https' --tlsv1.2 https://download.docker.com/linux/ubuntu/gpg -o "$tmpkey"
fpr="$(gpg --show-keys --with-colons "$tmpkey" 2>/dev/null | awk -F: '/^fpr/ {print $10}')"
if ! printf '%s\n' "$fpr" | grep -qx '${DOCKER_GPG_FINGERPRINT}'; then
  echo "Signing key fingerprint mismatch (got: $fpr). Aborting before adding any repository."; rm -f "$tmpkey"; exit 13
fi
install -m 0755 -d /etc/apt/keyrings
install -m 0644 "$tmpkey" /etc/apt/keyrings/docker.asc
rm -f "$tmpkey"

step "5/8 add Docker apt repository"
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
apt-get update

step "6/8 install packages"
apt-get install -y ${INSTALL_PACKAGES.join(' ')}

step "7/8 docker group"
if [ "$ADD_GROUP" = 1 ] && [ "$SSH_USER" != root ]; then
  usermod -aG docker "$SSH_USER"
  echo "added $SSH_USER to the docker group (takes effect on the next SSH login; Baron reconnects automatically)"
else
  echo "skipped"
fi

step "8/8 verify"
systemctl is-active docker
docker version --format 'Docker Engine {{.Server.Version}}'
docker compose version
`;

/**
 * Runs as root after approval. "$1" job id, "$2" SSH user, "$3" add-to-docker-group flag.
 * Prints "@@BARON@@ started <id>" on success.
 */
export const INSTALL_LAUNCH_SCRIPT =
  String.raw`set -eu
JOB="$1"; SSH_USER="$2"; ADD_GROUP="$3"
if [ "$(id -u)" != 0 ]; then echo "must run as root" >&2; exit 20; fi
DIR="/opt/baron/jobs/$JOB"
if [ -e "$DIR" ]; then echo "job $JOB already exists" >&2; exit 21; fi
install -d -m 0755 /opt/baron /opt/baron/jobs
install -d -m 0755 "$DIR"
cat > "$DIR/run.sh" <<'BARON_INSTALLER_EOF'
` +
  INSTALLER_BODY +
  String.raw`BARON_INSTALLER_EOF
chmod 0700 "$DIR/run.sh"
printf '{"kind":"docker.install","job":"%s","user":"%s","addGroup":%s,"started":"%s"}\n' "$JOB" "$SSH_USER" "$ADD_GROUP" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$DIR/job.json"
echo queued > "$DIR/status"
: > "$DIR/output.log"
# Everything stays owned by root (the user must not be able to swap run.sh before it runs as root);
# status/output are world-readable so the SSH user can follow the job without sudo. No secrets are written there.
chmod 0644 "$DIR/job.json" "$DIR/status" "$DIR/output.log"
if command -v systemd-run >/dev/null 2>&1; then
  systemd-run --quiet --collect --unit "baron-job-$JOB" \
    -p StandardOutput="append:$DIR/output.log" -p StandardError="append:$DIR/output.log" \
    /bin/bash "$DIR/run.sh" "$SSH_USER" "$ADD_GROUP"
else
  setsid nohup /bin/bash "$DIR/run.sh" "$SSH_USER" "$ADD_GROUP" >> "$DIR/output.log" 2>&1 < /dev/null &
fi
echo "@@BARON@@ started $JOB"
`;
