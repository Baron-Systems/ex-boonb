/**
 * READ-ONLY server probe. Sent over stdin to `bash --noprofile --norc -s`.
 *
 * Rules (enforced by test/unit/probeSafety.test.ts):
 *  - only inspection commands (cat, uname, df, ss, systemctl is-active, docker ps/ls/info/version, find -maxdepth …)
 *  - no sudo, no package managers, no writes/redirections to files, no service state changes, no docker mutations
 *  - every command is wrapped in `timeout`, so a hung command cannot block the probe
 * Output: sections delimited by "@@BARON@@ begin <name>" / "@@BARON@@ end <name> <exit-code>".
 */
export const PROBE_VERSION = 1;

export const PROBE_SCRIPT = String.raw`set -u
export LC_ALL=C LANG=C
M='@@BARON@@'
sec() { n="$1"; shift; printf '%s begin %s\n' "$M" "$n"; timeout 20 "$@" 2>&1; rc=$?; printf '\n%s end %s %s\n' "$M" "$n" "$rc"; }
sec probe echo ${PROBE_VERSION}
sec os cat /etc/os-release
sec kernel uname -srm
sec arch uname -m
sec virt systemd-detect-virt
sec hostname hostname
sec cpu nproc
sec cpumodel grep -m1 "model name" /proc/cpuinfo
sec meminfo cat /proc/meminfo
sec loadavg cat /proc/loadavg
sec uptime cat /proc/uptime
sec df df -PB1 -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs
sec id id
sec timesync timedatectl show -p NTPSynchronized -p Timezone
sec listen ss -H -ltn
sec services systemctl is-active docker containerd nginx apache2 caddy traefik haproxy mariadb mysql postgresql redis-server
sec docker_path sh -c "command -v docker"
sec docker_version docker version --format "{{json .}}"
sec compose_version docker compose version --short
sec compose_v1 sh -c "command -v docker-compose"
sec docker_info docker info --format "{{json .}}"
sec docker_ps docker ps -a --no-trunc --format "{{json .}}"
sec docker_networks docker network ls --no-trunc --format "{{json .}}"
sec docker_volumes docker volume ls --format "{{json .}}"
sec baron_state cat /opt/baron/state.json
sec benches find /home /opt /srv -maxdepth 4 -type f -path "*/sites/common_site_config.json"
`;
