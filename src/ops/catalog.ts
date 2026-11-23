import { PROBE_SCRIPT } from '../preflight/probeScript';
import { INSTALL_CHECK_SCRIPT, INSTALL_LAUNCH_SCRIPT } from '../docker/installScripts';
import { INSPECT_SCRIPT, PREPARE_SCRIPT, STATE_CAS_SCRIPT } from '../baron/layout';
import {
  GIT_CHECK_SCRIPT,
  HOSTKEY_PIN_SCRIPT,
  HOSTKEY_SCAN_SCRIPT,
  KEY_CREATE_SCRIPT,
  KEY_DELETE_SCRIPT,
  KEY_ROTATE_SCRIPT,
  KEYS_STATUS_SCRIPT,
} from '../apps/gitScripts';
import { HTTPS_SOURCE_RE, IMAGE_REGISTRY_RE } from '../core/config/sources';
import { BUILDER_RESOLVE_SCRIPT, PROFILE_READ_SCRIPT, PROFILE_SAVE_SCRIPT, PROFILES_LIST_SCRIPT } from '../profiles/profileScripts';

/**
 * The complete catalog of remote operations. ConnectionManager refuses anything not in this catalog.
 *
 *  - Scripts are CONSTANTS. Parameters are never interpolated into script text: they are passed as positional
 *    arguments ("$1", "$2", …) to `bash -s --`, each validated against a strict pattern and shell-quoted.
 *  - `risk` drives the safety gate: read → no prompt; change → confirmation; destructive → typed confirmation.
 *  - Non-read operations can only run with an Approval minted by the SafetyGate (see ops/safety.ts).
 */
export type Risk = 'read' | 'change' | 'destructive';

export interface ParamSpec {
  name: string;
  re: RegExp;
}

export interface OpSpec {
  readonly id: string;
  readonly title: string;
  readonly risk: Risk;
  /** Needs root: runs through sudo (or directly when the SSH user is root). */
  readonly sudo: boolean;
  readonly params: readonly ParamSpec[];
  readonly script: string;
  readonly timeoutMs: number;
  /** Human-readable equivalent command shown in confirmations and the audit log. */
  readonly display: (args: readonly string[]) => string;
}

export const P = {
  containerId: { name: 'container', re: /^[a-f0-9]{12,64}$/ },
  imageId: { name: 'image', re: /^sha256:[a-f0-9]{64}$/ },
  networkId: { name: 'network', re: /^[a-f0-9]{12,64}$/ },
  volumeName: { name: 'volume', re: /^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$/ },
  tail: { name: 'tail', re: /^(\d{1,6}|all)$/ },
  since: { name: 'since', re: /^$|^\d{1,6}[smh]$|^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?$/ },
  flag: { name: 'flag', re: /^[01]$/ },
  jobId: { name: 'job', re: /^[a-z0-9][a-z0-9-]{7,63}$/ },
  offset: { name: 'offset', re: /^\d{1,12}$/ },
  username: { name: 'user', re: /^[a-z_][a-z0-9_.-]{0,31}$/ },
  revision: { name: 'revision', re: /^\d{1,9}$/ },
  /** base64 payload (state JSON). Bounded well below the 128 KiB single-argument limit of Linux. */
  b64: { name: 'payload', re: /^[A-Za-z0-9+/]{4,96000}={0,2}$/ },
  appId: { name: 'app id', re: /^[a-z0-9][a-z0-9-]{7,63}$/ },
  appIdOrEmpty: { name: 'app id', re: /^$|^[a-z0-9][a-z0-9-]{7,63}$/ },
  pkg: { name: 'package', re: /^[a-z][a-z0-9_]{1,62}$/ },
  gitUrl: {
    name: 'repository url',
    re: /^(https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/|ssh:\/\/([A-Za-z0-9._-]{1,32}@)?[A-Za-z0-9.-]+(:\d{1,5})?\/|[A-Za-z0-9._-]{1,32}@[A-Za-z0-9.-]+:)[A-Za-z0-9._~/-]{1,300}$/,
  },
  branch: { name: 'branch', re: /^(?!-)(?!.*\.\.)[A-Za-z0-9._/+-]{1,200}$/ },
  commitOrEmpty: { name: 'commit', re: /^$|^[0-9a-f]{40}$/ },
  host: { name: 'host', re: /^(?!-)[A-Za-z0-9.-]{1,253}$/ },
  port: { name: 'port', re: /^([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$/ },
  khHost: { name: 'known_hosts host', re: /^(\[[A-Za-z0-9.-]{1,253}\]:\d{1,5}|[A-Za-z0-9.-]{1,253})$/ },
  keyComment: { name: 'key comment', re: /^baron:[A-Za-z0-9._-]{1,64}:[a-z0-9_]{1,63}$/ },
  profileId: { name: 'profile id', re: /^p-[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/ },
  baseImageRef: { name: 'base image', re: /^python:\d{1,2}\.\d{1,2}-slim-trixie$/ },
  nodeMajor: { name: 'node major', re: /^\d{2}$/ },
  imageRegistry: { name: 'image registry', re: IMAGE_REGISTRY_RE },
  httpsSource: { name: 'source URL', re: HTTPS_SOURCE_RE },
} as const;

const op = (o: OpSpec): OpSpec => Object.freeze(o);

/**
 * Streaming watchdog: the streaming command runs in the background while the script waits on stdin, which Baron keeps
 * open. When the local ssh client stops (cancel, close, disconnect) stdin reaches EOF and the remote child is stopped —
 * so no orphaned `docker logs -f` / `docker events` keeps running on the server.
 */
const WATCHDOG = String.raw`child=$!
while kill -0 "$child" 2>/dev/null; do
  if read -r -t 1 _; then :; else rc=$?; if [ "$rc" -le 128 ]; then kill "$child" 2>/dev/null; break; fi; fi
done
wait "$child" 2>/dev/null
`;

// ---------- read ----------

export const OP_TEST = op({
  id: 'connection.test',
  title: 'Test connection',
  risk: 'read',
  sudo: false,
  params: [],
  script: 'printf "%s\\n%s\\n%s\\n" "$(id -un)" "$(hostname)" "$(uname -m)"\n',
  timeoutMs: 20_000,
  display: () => 'id -un; hostname; uname -m',
});

export const OP_PREFLIGHT = op({
  id: 'preflight.probe',
  title: 'Preflight probe',
  risk: 'read',
  sudo: false,
  params: [],
  script: PROBE_SCRIPT,
  timeoutMs: 180_000,
  display: () => 'read-only preflight probe',
});

/** Full Docker inventory: containers (inspect), images, networks, volumes, live stats. */
export const OP_DOCKER_INVENTORY = op({
  id: 'docker.inventory',
  title: 'Docker inventory',
  risk: 'read',
  sudo: false,
  params: [],
  script: String.raw`set -u
export LC_ALL=C
M='@@BARON@@'
sec() { n="$1"; shift; printf '%s begin %s\n' "$M" "$n"; timeout 30 "$@" 2>&1; rc=$?; printf '\n%s end %s %s\n' "$M" "$n" "$rc"; }
sec version docker version --format "{{json .}}"
sec ids docker ps -aq --no-trunc
ids=$(docker ps -aq --no-trunc 2>/dev/null | tr '\n' ' ')
if [ -n "$ids" ]; then sec inspect docker inspect $ids; else sec inspect echo "[]"; fi
sec images docker image ls --no-trunc --format "{{json .}}"
sec networks docker network ls --no-trunc --format "{{json .}}"
sec volumes docker volume ls --format "{{json .}}"
sec stats docker stats --no-stream --no-trunc --format "{{json .}}"
`,
  timeoutMs: 120_000,
  display: () => 'docker inspect / image ls / network ls / volume ls / stats --no-stream',
});

export const OP_DOCKER_LOGS = op({
  id: 'docker.logs',
  title: 'Container logs',
  risk: 'read',
  sudo: false,
  params: [P.containerId, P.tail, P.since, P.flag],
  script: String.raw`set -u
a="--timestamps --tail $2"
if [ -n "$3" ]; then a="$a --since $3"; fi
if [ "$4" = 1 ]; then a="$a --follow"; fi
docker logs $a -- "$1" 2>&1 &
${WATCHDOG}`,
  timeoutMs: 0, // streaming; cancelled by the user
  display: (a) => `docker logs --timestamps --tail ${a[1]}${a[2] ? ` --since ${a[2]}` : ''}${a[3] === '1' ? ' --follow' : ''} ${a[0].slice(0, 12)}`,
});

export const OP_DOCKER_EVENTS = op({
  id: 'docker.events',
  title: 'Docker events',
  risk: 'read',
  sudo: false,
  params: [],
  script: `docker events --format "{{json .}}" --filter type=container --filter type=image --filter type=network --filter type=volume 2>&1 &\n${WATCHDOG}`,
  timeoutMs: 0,
  display: () => 'docker events',
});

export const OP_INSTALL_CHECK = op({
  id: 'docker.install.check',
  title: 'Docker installation requirements check',
  risk: 'read',
  sudo: false,
  params: [],
  script: INSTALL_CHECK_SCRIPT,
  timeoutMs: 60_000,
  display: () => 'read-only Docker installation requirements check',
});

export const OP_JOB_STATUS = op({
  id: 'job.status',
  title: 'Job status',
  risk: 'read',
  sudo: false,
  params: [P.jobId, P.offset],
  script: String.raw`set -u
d="/opt/baron/jobs/$1"
if [ ! -d "$d" ]; then echo "@@BARON@@ missing"; else
  printf '@@BARON@@ status %s\n' "$(cat "$d/status" 2>/dev/null || echo unknown)"
  printf '@@BARON@@ exit %s\n' "$(cat "$d/exit_code" 2>/dev/null || echo -)"
  printf '@@BARON@@ size %s\n' "$(wc -c < "$d/output.log" 2>/dev/null || echo 0)"
  printf '@@BARON@@ log\n'
  tail -c +"$(( $2 + 1 ))" "$d/output.log" 2>/dev/null | head -c 200000
fi
`,
  timeoutMs: 20_000,
  display: (a) => `read /opt/baron/jobs/${a[0]}`,
});

export const OP_JOBS_LIST = op({
  id: 'jobs.list',
  title: 'List jobs',
  risk: 'read',
  sudo: false,
  params: [],
  script: String.raw`for d in /opt/baron/jobs/*/; do
  [ -f "$d/job.json" ] || continue
  printf '%s\t%s\t%s\n' "$(basename "$d")" "$(cat "$d/status" 2>/dev/null || echo unknown)" "$(head -c 2000 "$d/job.json" | tr -d '\n\t')"
done
`,
  timeoutMs: 20_000,
  display: () => 'ls /opt/baron/jobs',
});

export const OP_BARON_INSPECT = op({
  id: 'baron.inspect',
  title: 'Inspect Baron server layout',
  risk: 'read',
  sudo: false,
  params: [],
  script: INSPECT_SCRIPT,
  timeoutMs: 20_000,
  display: () => 'stat /opt/baron/*; cat /opt/baron/state/state.json',
});

export const OP_KEYS_STATUS = op({
  id: 'git.keys.status',
  title: 'Deploy keys and Git host keys',
  risk: 'read',
  sudo: false,
  params: [],
  script: KEYS_STATUS_SCRIPT,
  timeoutMs: 20_000,
  display: () => 'list /opt/baron/secrets/deploy/*.pub fingerprints; read git_known_hosts',
});

export const OP_HOSTKEY_SCAN = op({
  id: 'git.hostkey.scan',
  title: 'Fetch Git host keys',
  risk: 'read',
  sudo: false,
  params: [P.host, P.port],
  script: HOSTKEY_SCAN_SCRIPT,
  timeoutMs: 30_000,
  display: (a) => `ssh-keyscan -p ${a[1]} ${a[0]}`,
});

export const OP_GIT_CHECK = op({
  id: 'git.check',
  title: 'Check repository access, branch, commit and structure',
  risk: 'read',
  sudo: false,
  params: [P.gitUrl, P.branch, P.commitOrEmpty, P.appIdOrEmpty, P.pkg],
  script: GIT_CHECK_SCRIPT,
  timeoutMs: 900_000,
  display: (a) => `git ls-remote / partial clone (temp, removed) ${a[0]} ${a[1]}${a[2] ? ` @ ${a[2].slice(0, 12)}` : ''}`,
});

export const OP_PROFILES_LIST = op({
  id: 'profiles.list',
  title: 'List Framework Profiles',
  risk: 'read',
  sudo: false,
  params: [],
  script: PROFILES_LIST_SCRIPT,
  timeoutMs: 30_000,
  display: () => 'read /opt/baron/profiles/*/rev-*.json (with integrity check)',
});

export const OP_PROFILE_READ = op({
  id: 'profiles.read',
  title: 'Read a profile revision',
  risk: 'read',
  sudo: false,
  params: [P.profileId, P.revision],
  script: PROFILE_READ_SCRIPT,
  timeoutMs: 20_000,
  display: (a) => `cat /opt/baron/profiles/${a[0]}/rev-${a[1]}.json`,
});

export const OP_BUILDER_RESOLVE = op({
  id: 'builder.resolve',
  title: 'Resolve base image digest and Node checksum',
  risk: 'read',
  sudo: false,
  params: [P.baseImageRef, P.nodeMajor, P.imageRegistry, P.httpsSource],
  script: BUILDER_RESOLVE_SCRIPT,
  timeoutMs: 150_000,
  display: (a) => `docker buildx imagetools inspect ${a[2]}/${a[0]} (no pull); ${a[3]}/latest-v${a[1]}.x/SHASUMS256.txt`,
});

// ---------- change ----------

export const OP_PROFILE_SAVE = op({
  id: 'profiles.save',
  title: 'Save Framework Profile revision',
  risk: 'change',
  sudo: false,
  params: [P.profileId, P.revision, P.b64],
  script: PROFILE_SAVE_SCRIPT,
  timeoutMs: 60_000,
  display: (a) => `create /opt/baron/profiles/${a[0]}/rev-${a[1]}.json (immutable, 0440; verified on the server)`,
});

export const OP_HOSTKEY_PIN = op({
  id: 'git.hostkey.pin',
  title: 'Pin Git host key',
  risk: 'change',
  sudo: false,
  params: [P.khHost, P.b64],
  script: HOSTKEY_PIN_SCRIPT,
  timeoutMs: 30_000,
  display: (a) => `pin host key(s) for ${a[0]} in /opt/baron/secrets/git_known_hosts`,
});

export const OP_KEY_CREATE = op({
  id: 'git.key.create',
  title: 'Create deploy key',
  risk: 'change',
  sudo: false,
  params: [P.appId, P.keyComment],
  script: KEY_CREATE_SCRIPT,
  timeoutMs: 30_000,
  display: (a) => `ssh-keygen -t ed25519 → /opt/baron/secrets/deploy/${a[0]} (0600, private key stays on the server)`,
});

export const OP_KEY_ROTATE = op({
  id: 'git.key.rotate',
  title: 'Rotate deploy key',
  risk: 'change',
  sudo: false,
  params: [P.appId, P.keyComment],
  script: KEY_ROTATE_SCRIPT,
  timeoutMs: 30_000,
  display: (a) => `new ed25519 key for ${a[0]}; previous key kept as .retired-${a[0]}-<time> until deleted`,
});

/** One-time server preparation (root). "$1" SSH user, "$2" base64 initial state. */
export const OP_BARON_PREPARE = op({
  id: 'baron.prepare',
  title: 'Prepare server for Baron',
  risk: 'change',
  sudo: true,
  params: [P.username, P.b64],
  script: PREPARE_SCRIPT,
  timeoutMs: 60_000,
  display: (a) => `sudo: create /opt/baron layout (owner ${a[0]} for state/profiles/sites/secrets); initialise state.json if absent`,
});

/** Compare-and-swap write of the server state (as the SSH user, under flock). */
export const OP_STATE_CAS = op({
  id: 'baron.state.cas',
  title: 'Update Baron server state',
  risk: 'change',
  sudo: false,
  params: [P.revision, P.b64],
  script: STATE_CAS_SCRIPT,
  timeoutMs: 60_000,
  display: (a) => `write /opt/baron/state/state.json (revision ${a[0]} → ${Number(a[0]) + 1}, atomic, flock)`,
});

const containerAction = (verb: 'start' | 'stop' | 'restart'): OpSpec =>
  op({
    id: `docker.container.${verb}`,
    title: `${verb[0].toUpperCase()}${verb.slice(1)} container`,
    risk: 'change',
    sudo: false,
    params: [P.containerId],
    script: `docker ${verb} -- "$1"\n`,
    timeoutMs: 120_000,
    display: (a) => `docker ${verb} ${a[0].slice(0, 12)}`,
  });

export const OP_CONTAINER_START = containerAction('start');
export const OP_CONTAINER_STOP = containerAction('stop');
export const OP_CONTAINER_RESTART = containerAction('restart');

/** Starts the Docker installation as a detached job (root). Arguments: job id, SSH user, add-to-docker-group flag. */
export const OP_INSTALL_RUN = op({
  id: 'docker.install.run',
  title: 'Install Docker Engine',
  risk: 'change',
  sudo: true,
  params: [P.jobId, P.username, P.flag],
  script: INSTALL_LAUNCH_SCRIPT,
  timeoutMs: 60_000,
  display: (a) =>
    `sudo: install Docker Engine + Compose plugin from download.docker.com (job ${a[0]})${a[2] === '1' ? `; usermod -aG docker ${a[1]}` : ''}`,
});

// ---------- destructive ----------

export const OP_KEY_DELETE = op({
  id: 'git.key.delete',
  title: 'Delete deploy key',
  risk: 'destructive',
  sudo: false,
  params: [P.appId],
  script: KEY_DELETE_SCRIPT,
  timeoutMs: 30_000,
  display: (a) => `shred /opt/baron/secrets/deploy/${a[0]} (+ retired copies)`,
});

export const OP_CONTAINER_RM = op({
  id: 'docker.container.rm',
  title: 'Remove container',
  risk: 'destructive',
  sudo: false,
  params: [P.containerId],
  script: 'docker container rm -- "$1"\n', // no --force: a running container is refused by Docker
  timeoutMs: 60_000,
  display: (a) => `docker container rm ${a[0].slice(0, 12)}`,
});

export const OP_IMAGE_RM = op({
  id: 'docker.image.rm',
  title: 'Remove image',
  risk: 'destructive',
  sudo: false,
  params: [P.imageId],
  script: 'docker image rm -- "$1"\n', // no --force
  timeoutMs: 120_000,
  display: (a) => `docker image rm ${a[0].slice(7, 19)}`,
});

export const OP_NETWORK_RM = op({
  id: 'docker.network.rm',
  title: 'Remove network',
  risk: 'destructive',
  sudo: false,
  params: [P.networkId],
  script: 'docker network rm -- "$1"\n',
  timeoutMs: 60_000,
  display: (a) => `docker network rm ${a[0].slice(0, 12)}`,
});

export const OP_VOLUME_RM = op({
  id: 'docker.volume.rm',
  title: 'Remove volume',
  risk: 'destructive',
  sudo: false,
  params: [P.volumeName],
  script: 'docker volume rm -- "$1"\n', // no --force
  timeoutMs: 60_000,
  display: (a) => `docker volume rm ${a[0]}`,
});

export const CATALOG: ReadonlyMap<string, OpSpec> = new Map(
  [
    OP_TEST, OP_PREFLIGHT, OP_DOCKER_INVENTORY, OP_DOCKER_LOGS, OP_DOCKER_EVENTS, OP_INSTALL_CHECK, OP_JOB_STATUS, OP_JOBS_LIST,
    OP_PROFILES_LIST, OP_PROFILE_READ, OP_BUILDER_RESOLVE, OP_PROFILE_SAVE,
    OP_BARON_INSPECT, OP_KEYS_STATUS, OP_HOSTKEY_SCAN, OP_GIT_CHECK, OP_HOSTKEY_PIN, OP_KEY_CREATE, OP_KEY_ROTATE, OP_KEY_DELETE,
    OP_CONTAINER_START, OP_CONTAINER_STOP, OP_CONTAINER_RESTART, OP_INSTALL_RUN, OP_BARON_PREPARE, OP_STATE_CAS,
    OP_CONTAINER_RM, OP_IMAGE_RM, OP_NETWORK_RM, OP_VOLUME_RM,
  ].map((o) => [o.id, o]),
);

/** True when `o` is the catalog entry itself (same object, unmodified script). */
export function isCatalogued(o: OpSpec): boolean {
  const known = CATALOG.get(o.id);
  return !!known && known === o && known.script === o.script;
}

/** Validate arguments for an operation; returns an error message or undefined. */
export function checkArgs(o: OpSpec, args: readonly string[]): string | undefined {
  if (args.length !== o.params.length) {
    return `${o.id} expects ${o.params.length} argument(s), got ${args.length}.`;
  }
  for (let i = 0; i < args.length; i++) {
    if (typeof args[i] !== 'string' || !o.params[i].re.test(args[i])) {
      return `Invalid ${o.params[i].name} argument for ${o.id}.`;
    }
  }
  return undefined;
}

/** POSIX single-quote shell escaping. */
export function shq(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
