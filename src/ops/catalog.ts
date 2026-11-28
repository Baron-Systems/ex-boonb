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
import { HTTPS_SOURCE_RE, IMAGE_REF_RE, IMAGE_REGISTRY_RE } from '../core/config/sources';
import { BUILDER_RESOLVE_HELPER_SCRIPT, BUILDER_RESOLVE_SCRIPT, PROFILE_READ_SCRIPT, PROFILE_SAVE_SCRIPT, PROFILES_LIST_SCRIPT } from '../profiles/profileScripts';
import { HELPER_INSTALL_SCRIPT, HELPER_PROBE_SCRIPT, HELPER_REMOVE_SCRIPT } from '../helper/scripts';
import { HELPER_PATH } from '../helper/protocol';
import { ACME_EMAIL_RE, SITE_NAME_RE } from '../sites/model';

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
  /**
   * baron-helper verb (Phase 4d.0): the operation runs `sudo -n /opt/baron/bin/baron-helper <verb> <pos…> <flags…>`
   * instead of a script. Change/destructive verbs need the UI approval (SafetyGate) like every other change.
   */
  readonly helper?: HelperVerb;
}

export interface HelperVerb {
  readonly verb: string;
  /** Positional arguments and flags for the helper (exactly what is signed). */
  readonly build: (args: readonly string[]) => { pos: string[]; flags: Record<string, string | true> };
  readonly stream?: boolean;
  /** The operation takes one secret JSON document on stdin (never on the command line). Only site-create. */
  readonly secretStdin?: boolean;
  /** The operation takes (non-secret, possibly large) data on stdin. Only backup-upload. */
  readonly dataStdin?: boolean;
}

/** argv for the helper: positionals, then flags (`--name value` or bare `--name`). */
export function helperArgv(h: HelperVerb, args: readonly string[]): string[] {
  const { pos, flags } = h.build(args);
  const out = [...pos];
  for (const [k, v] of Object.entries(flags)) {
    out.push(`--${k}`);
    if (v !== true) {
      out.push(v);
    }
  }
  return out;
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
  imageRefTag: { name: 'image reference', re: IMAGE_REF_RE },
  buildRevision: { name: 'revision', re: /^[1-9]\d{0,5}$/ },
  hash12: { name: 'build id', re: /^[0-9a-f]{12}$/ },
  /** Site name = the final domain (lowercase, at least one dot). Same rule as the helper. */
  siteName: { name: 'site name', re: SITE_NAME_RE },
  siteMode: { name: 'mode', re: /^(economy|isolated)$/ },
  siteTier: { name: 'size', re: /^(small|medium|large)$/ },
  siteApps: { name: 'applications', re: /^(none|[a-z][a-z0-9_]{1,62}(,[a-z][a-z0-9_]{1,62}){0,19})$/ },
  tlsMode: { name: 'certificate', re: /^(auto|internal)$/ },
  backupId: { name: 'backup', re: /^\d{8}-\d{6}-(manual|scheduled|pre-update|pre-remove|pre-restore|uploaded|pre-maint)$/ },
  backupFile: { name: 'backup file', re: /^(\d{8}_\d{6}-[a-z0-9_-]{1,80}-(database\.sql\.gz|files\.tar|private-files\.tar|site_config_backup\.json)|manifest\.json)$/ },
  uploadId: { name: 'upload id', re: /^[0-9a-f]{16}$/ },
  /** A backup file, or (Phase 9) the same file encrypted for the backup server. */
  uploadFile: { name: 'backup file', re: /^(\d{8}_\d{6}-[a-z0-9_-]{1,80}-(database\.sql\.gz|files\.tar|private-files\.tar|site_config_backup\.json)|manifest\.json)(\.gpg)?$/ },
  vaultFile: { name: 'offsite file', re: /^((\d{8}_\d{6}-[a-z0-9_-]{1,80}-(database\.sql\.gz|files\.tar|private-files\.tar|site_config_backup\.json)|manifest\.json)\.gpg|meta\.json)$/ },
  edPub: { name: 'public key', re: /^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$/ },
  vaultLabel: { name: 'name', re: /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/ },
  vaultKeep: { name: 'count', re: /^[1-9]\d{0,2}$/ },
  offsiteScope: { name: 'site', re: new RegExp(`^(all|${SITE_NAME_RE.source.replace(/^\^|\$$/g, '')})$`) },
  backupIdOrEmpty: { name: 'backup', re: /^$|^\d{8}-\d{6}-(manual|scheduled|pre-update|pre-remove|pre-restore|uploaded|pre-maint)$/ },
  maintAction: { name: 'action', re: /^(clear-cache|maintenance-on|maintenance-off|scheduler-on|scheduler-off)$/ },
  imageKind: { name: 'part', re: /^(image|manifest)$/ },
  onOff: { name: 'on/off', re: /^(on|off)$/ },
  appsList: { name: 'applications', re: /^(?!none$)[a-z][a-z0-9_]{1,62}(,[a-z][a-z0-9_]{1,62}){0,19}$/ },
  chunk: { name: 'chunk', re: /^\d{1,6}$/ },
  backupHour: { name: 'hour', re: /^([01]\d|2[0-3]|off)$/ },
  keepCount: { name: 'count', re: /^\d{1,3}$/ },
  emailOrEmpty: { name: 'e-mail', re: ACME_EMAIL_RE },
  fullId: { name: 'full id', re: /^[a-f0-9]{64}$/ },
  uuid: { name: 'uuid', re: /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/ },
  kid: { name: 'key id', re: /^[0-9a-f]{8}$/ },
  /** Raw Ed25519 public key, base64url (43 chars; the last one carries 4 bits). */
  pub: { name: 'public key', re: /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/ },
  hex64: { name: 'sha256', re: /^[0-9a-f]{64}$/ },
  sudoUser: { name: 'user', re: /^[a-z_][a-z0-9_-]{0,31}$/ },
  auditN: { name: 'count', re: /^[1-9]\d{0,2}$|^1000$/ },
  execUser: { name: 'exec user', re: /^(frappe)?$/ },
  helperTail: { name: 'tail', re: /^([1-9]\d{0,4}|100000|all)$/ },
  logLines: { name: 'lines', re: /^[1-9]\d{0,4}$/ },
  siteServiceOrEmpty: { name: 'service', re: /^(|backend|websocket|worker|scheduler|frontend|redis-cache|redis-queue|db)$/ },
  appLogFile: { name: 'log file', re: /^(bench|site)\/[a-z][a-z0-9_-]{0,60}\.log(\.[1-9])?$/ },
  helperSince: { name: 'since', re: /^$|^[1-9]\d{0,5}[smh]$|^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?$/ },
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


// ---------- baron-helper (Phase 4d.0) ----------
// Every Docker operation on a server with a verified helper goes through these. The Baron account has no direct
// Docker access there. Reads need nothing more; changes need the UI approval (SafetyGate). Like Remote-SSH, SSH access to
// the Baron account is the credential — there are no per-computer keys (0.5.2).

const hop = (o: Omit<OpSpec, 'sudo' | 'script'> & { helper: HelperVerb }): OpSpec =>
  op({ ...o, sudo: false, script: '' });
const H = (verb: string, build: HelperVerb['build'] = (a) => ({ pos: [...a], flags: {} }), stream = false, secretStdin = false, dataStdin = false): HelperVerb =>
  Object.freeze({ verb, build, stream, ...(secretStdin ? { secretStdin } : {}), ...(dataStdin ? { dataStdin } : {}) });
const hdisplay = (verb: string) => (a: readonly string[]) => `sudo -n ${HELPER_PATH} ${verb}${a.length ? ' ' + a.join(' ') : ''}`;

export const OP_H_VERSION = hop({ id: 'helper.version', title: 'Helper version', risk: 'read', params: [], timeoutMs: 30_000, display: hdisplay('version'), helper: H('version') });
export const OP_H_DOCKER_INFO = hop({ id: 'helper.docker-info', title: 'Docker info (helper)', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('docker-info'), helper: H('docker-info') });
export const OP_H_INVENTORY = hop({ id: 'helper.inventory', title: 'Docker inventory (helper)', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('inventory'), helper: H('inventory') });
export const OP_H_EVENTS = hop({ id: 'helper.events', title: 'Docker events (helper)', risk: 'read', params: [], timeoutMs: 0, display: hdisplay('events'), helper: H('events', undefined, true) });
export const OP_H_LOGS = hop({
  id: 'helper.logs',
  title: 'Container logs (helper)',
  risk: 'read',
  params: [P.fullId, P.helperTail, P.helperSince, P.flag],
  timeoutMs: 0,
  display: (a) => `sudo -n ${HELPER_PATH} logs ${a[0].slice(0, 12)} ${a[1]}${a[2] ? ` --since ${a[2]}` : ''}${a[3] === '1' ? ' --follow' : ''}`,
  helper: H('logs', (a) => ({ pos: [a[0], a[1]], flags: { ...(a[2] ? { since: a[2] } : {}), ...(a[3] === '1' ? { follow: true as const } : {}) } }), true),
});
/** Root contacts a registry (cloud-metadata names and obfuscated IP forms refused by the helper), fresh empty Docker config. */
export const OP_H_IMAGETOOLS = hop({
  id: 'helper.imagetools-inspect',
  title: 'Resolve base image digest (helper)',
  risk: 'read',
  params: [P.imageRegistry, P.baseImageRef],
  timeoutMs: 120_000,
  display: hdisplay('imagetools-inspect'),
  helper: H('imagetools-inspect'),
});
export const OP_H_AUDIT_TAIL = hop({ id: 'helper.audit-tail', title: 'Server audit log (helper)', risk: 'read', params: [P.auditN], timeoutMs: 30_000, display: hdisplay('audit-tail'), helper: H('audit-tail') });

const hContainer = (verb: 'start' | 'stop' | 'restart' | 'rm', risk: Risk): OpSpec =>
  hop({
    id: `helper.container-${verb}`,
    title: `${verb === 'rm' ? 'Remove' : verb[0].toUpperCase() + verb.slice(1)} container`,
    risk,
    params: [P.fullId],
    timeoutMs: 150_000,
    display: (a) => `sudo -n ${HELPER_PATH} container-${verb} ${a[0].slice(0, 12)}  (→ docker ${verb === 'rm' ? 'container rm' : verb} -- <id>)`,
    helper: H(`container-${verb}`),
  });
export const OP_H_CONTAINER_START = hContainer('start', 'change');
export const OP_H_CONTAINER_STOP = hContainer('stop', 'change');
export const OP_H_CONTAINER_RESTART = hContainer('restart', 'change');
export const OP_H_CONTAINER_RM = hContainer('rm', 'destructive');
export const OP_H_IMAGE_RM = hop({ id: 'helper.image-rm', title: 'Remove image', risk: 'destructive', params: [P.imageId], timeoutMs: 150_000, display: (a) => `sudo -n ${HELPER_PATH} image-rm ${a[0].slice(7, 19)}  (→ docker image rm -- <id>, never --force)`, helper: H('image-rm') });
export const OP_H_NETWORK_RM = hop({ id: 'helper.network-rm', title: 'Remove network', risk: 'destructive', params: [P.fullId], timeoutMs: 150_000, display: (a) => `sudo -n ${HELPER_PATH} network-rm ${a[0].slice(0, 12)}  (→ docker network rm -- <id>)`, helper: H('network-rm') });
export const OP_H_VOLUME_RM = hop({ id: 'helper.volume-rm', title: 'Remove volume', risk: 'destructive', params: [P.volumeName], timeoutMs: 150_000, display: (a) => `sudo -n ${HELPER_PATH} volume-rm ${a[0]}  (→ docker volume rm -- <name>, never --force)`, helper: H('volume-rm') });
/**
 * Interactive container shell (terminal only; never run through `connections.run`): `exec-shell <id> [--user frappe]`. The
 * catalog entry exists for the UI approval and the audit; the helper applies the exec policy.
 */
export const OP_H_EXEC_SHELL = hop({
  id: 'helper.exec-shell',
  title: 'Open a shell in a container',
  risk: 'change',
  params: [P.fullId, P.execUser],
  timeoutMs: 0,
  display: (a) => `sudo -n ${HELPER_PATH} exec-shell ${a[0].slice(0, 12)}${a[1] ? ' --user frappe' : ''}  (→ docker exec -it <fixed shell>, exec policy checked)`,
  helper: H('exec-shell', (a) => ({ pos: [a[0]], flags: a[1] ? { user: a[1] } : ({} as Record<string, string>) })),
});

// ---------- Phase 4d: image builds (helper verbs; the helper renders the Dockerfile from its own template) ----------

/**
 * Start building baron/frappe:<hash12> from a SAVED profile revision. Args: profile id, revision, then the build sources
 * (image registry, Node dist URL, PyPI index, npm registry, Debian mirror, BuildKit image). Returns at once; the build runs
 * in a systemd unit on the server.
 */
export const OP_H_BUILD_START = hop({
  id: 'helper.build-start',
  title: 'Build Frappe image',
  risk: 'change',
  params: [P.profileId, P.buildRevision, P.imageRegistry, P.httpsSource, P.httpsSource, P.httpsSource, P.httpsSource, P.imageRefTag],
  timeoutMs: 180_000,
  display: (a) => `sudo -n ${HELPER_PATH} build-start ${a[0]} ${a[1]}  (→ baron/frappe:<hash12>, Dockerfile from the helper's template; sources ${a[2]}, ${a[3]}, ${a[4]}, ${a[5]}, ${a[6]}; BuildKit ${a[7]})`,
  helper: H('build-start'),
});
export const OP_H_BUILD_STATUS = hop({ id: 'helper.build-status', title: 'Build status', risk: 'read', params: [P.hash12], timeoutMs: 30_000, display: hdisplay('build-status'), helper: H('build-status') });
export const OP_H_BUILD_LOG = hop({
  id: 'helper.build-log',
  title: 'Build log',
  risk: 'read',
  params: [P.hash12, P.flag],
  timeoutMs: 0,
  display: (a) => `sudo -n ${HELPER_PATH} build-log ${a[0]}${a[1] === '1' ? ' --follow' : ''}`,
  helper: H('build-log', (a) => ({ pos: [a[0]], flags: a[1] === '1' ? { follow: true as const } : ({} as Record<string, string | true>) }), true),
});
export const OP_H_BUILD_CANCEL = hop({ id: 'helper.build-cancel', title: 'Cancel image build', risk: 'change', params: [P.hash12], timeoutMs: 180_000, display: (a) => `sudo -n ${HELPER_PATH} build-cancel ${a[0]}  (→ systemctl stop baron-build-${a[0]}; temporary files removed)`, helper: H('build-cancel') });
export const OP_H_BUILDER_PRUNE = hop({ id: 'helper.builder-prune', title: 'Clear the build cache', risk: 'destructive', params: [], timeoutMs: 660_000, display: () => `sudo -n ${HELPER_PATH} builder-prune  (→ docker buildx prune --builder baron-builder --all --force; images are kept)`, helper: H('builder-prune') });

export const OP_H_SITE_LIST = hop({ id: 'helper.site-list', title: 'List sites', risk: 'read', params: [], timeoutMs: 60_000, display: hdisplay('site-list'), helper: H('site-list') });
export const OP_H_SITE_STATUS = hop({ id: 'helper.site-status', title: 'Site status', risk: 'read', params: [P.siteName], timeoutMs: 60_000, display: hdisplay('site-status'), helper: H('site-status') });
export const OP_H_SITE_LOG = hop({
  id: 'helper.site-log',
  title: 'Site creation log',
  risk: 'read',
  params: [P.siteName, P.flag],
  timeoutMs: 0,
  display: (a) => `sudo -n ${HELPER_PATH} site-log ${a[0]}${a[1] === '1' ? ' --follow' : ''}`,
  helper: H('site-log', (a) => ({ pos: [a[0]], flags: a[1] === '1' ? { follow: true as const } : ({} as Record<string, string | true>) }), true),
});
export const OP_H_SITE_CREATE = hop({
  id: 'helper.site-create',
  title: 'Create site',
  risk: 'change',
  params: [P.siteName, P.hash12, P.siteMode, P.siteTier, P.siteApps, P.imageRegistry],
  timeoutMs: 180_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-create ${a.join(' ')}  (Administrator password on stdin; compose project baron-${a[0].replace(/\./g, '-')} from the helper's template)`,
  helper: H('site-create', undefined, false, true),
});
export const OP_H_SITE_START = hop({ id: 'helper.site-start', title: 'Start site', risk: 'change', params: [P.siteName], timeoutMs: 360_000, display: hdisplay('site-start'), helper: H('site-start') });
export const OP_H_SITE_STOP = hop({ id: 'helper.site-stop', title: 'Stop site', risk: 'change', params: [P.siteName], timeoutMs: 360_000, display: hdisplay('site-stop'), helper: H('site-stop') });
export const OP_H_SITE_RESTART = hop({ id: 'helper.site-restart', title: 'Restart site', risk: 'change', params: [P.siteName], timeoutMs: 360_000, display: hdisplay('site-restart'), helper: H('site-restart') });
export const OP_H_PROXY_STATUS = hop({ id: 'helper.proxy-status', title: 'Proxy status', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('proxy-status'), helper: H('proxy-status') });
export const OP_H_SITE_DOMAIN = hop({
  id: 'helper.site-domain',
  title: 'Set site domain (HTTPS)',
  risk: 'change',
  params: [P.siteName, P.tlsMode, P.imageRegistry, P.flag, P.emailOrEmpty],
  timeoutMs: 900_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-domain ${a[0]} ${a[1]} ${a[2]}${a[3] === '1' ? ' --www' : ''}${a[4] ? ` --email ${a[4]}` : ''}  (Caddy proxy on ports 80/443; configuration from the helper's template)`,
  helper: H('site-domain', (a) => ({ pos: [a[0], a[1], a[2]], flags: { ...(a[3] === '1' ? { www: true as const } : {}), ...(a[4] ? { email: a[4] } : {}) } })),
});
export const OP_H_SITE_DOMAIN_REMOVE = hop({ id: 'helper.site-domain-remove', title: 'Remove site domain', risk: 'change', params: [P.siteName], timeoutMs: 180_000, display: hdisplay('site-domain-remove'), helper: H('site-domain-remove') });
export const OP_H_SITE_UPDATE = hop({
  id: 'helper.site-update',
  title: 'Update site',
  risk: 'change',
  params: [P.siteName, P.hash12, P.flag],
  timeoutMs: 600_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-update ${a[0]} ${a[1]}${a[2] === '1' ? ' --allow-version-label' : ''}  (pre-update backup; site stopped; migrate with baron/frappe:${a[1]}; assets refreshed; started)`,
  helper: H('site-update', (a) => ({ pos: [a[0], a[1]], flags: a[2] === '1' ? { 'allow-version-label': true as const } : ({} as Record<string, string | true>) })),
});
export const OP_H_SITE_ROLLBACK = hop({
  id: 'helper.site-rollback',
  title: 'Roll back site update',
  risk: 'destructive',
  params: [P.siteName],
  timeoutMs: 600_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-rollback ${a[0]}  (database and files restored from the pre-update backup; previous image)`,
  helper: H('site-rollback'),
});
export const OP_H_SITE_RESIZE = hop({ id: 'helper.site-resize', title: 'Change site size', risk: 'change', params: [P.siteName, P.siteTier], timeoutMs: 900_000, display: hdisplay('site-resize'), helper: H('site-resize') });
export const OP_H_IMAGES_UNUSED = hop({ id: 'helper.images-unused', title: 'Baron images and their use', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('images-unused'), helper: H('images-unused') });
/** Phase 8: one read-only snapshot (host /proc + statvfs, containers + docker stats, sites' Baron state). */
export const OP_H_MONITOR = hop({
  id: 'helper.monitor',
  title: 'Monitoring snapshot',
  risk: 'read',
  params: [P.flag],
  timeoutMs: 120_000,
  display: (a) => `sudo -n ${HELPER_PATH} monitor${a[0] === '1' ? ' --certs' : ''}`,
  helper: H('monitor', (a) => ({ pos: [], flags: a[0] === '1' ? { certs: true as const } : ({} as Record<string, string | true>) })),
});
/** All services of a site (docker compose logs), optionally one service, since, follow. */
export const OP_H_SITE_LOGS = hop({
  id: 'helper.site-logs',
  title: 'Site logs',
  risk: 'read',
  params: [P.siteName, P.logLines, P.siteServiceOrEmpty, P.helperSince, P.flag],
  timeoutMs: 0,
  display: (a) => `sudo -n ${HELPER_PATH} site-logs ${a[0]} ${a[1]}${a[2] ? ` --service ${a[2]}` : ''}${a[3] ? ` --since ${a[3]}` : ''}${a[4] === '1' ? ' --follow' : ''}`,
  helper: H(
    'site-logs',
    (a) => ({ pos: [a[0], a[1]], flags: { ...(a[2] ? { service: a[2] } : {}), ...(a[3] ? { since: a[3] } : {}), ...(a[4] === '1' ? { follow: true as const } : {}) } }),
    true,
  ),
});
/** The Frappe log files of a site (bench logs volume + sites/<site>/logs), listed as JSON. */
export const OP_H_SITE_APPLOGS = hop({ id: 'helper.site-applogs', title: 'List Framework log files', risk: 'read', params: [P.siteName], timeoutMs: 60_000, display: hdisplay('site-applog'), helper: H('site-applog') });
/** The last lines of one Frappe log file (read without following links; at most the last 4 MiB). */
export const OP_H_SITE_APPLOG = hop({
  id: 'helper.site-applog',
  title: 'Framework log file',
  risk: 'read',
  params: [P.siteName, P.appLogFile, P.logLines],
  timeoutMs: 120_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-applog ${a[0]} --file ${a[1]} --lines ${a[2]}`,
  helper: H('site-applog', (a) => ({ pos: [a[0]], flags: { file: a[1], lines: a[2] } }), true),
});
/** Cloudflare Tunnel connector (one per server): the tunnel token travels on stdin only. */
export const OP_H_TUNNEL_UP = hop({
  id: 'helper.tunnel-up',
  title: 'Start Cloudflare Tunnel connector',
  risk: 'change',
  params: [P.imageRegistry],
  timeoutMs: 900_000,
  display: (a) => `sudo -n ${HELPER_PATH} tunnel-up ${a[0]}  (cloudflared from the helper's template, pinned image; token on stdin → root-only file; no port opened)`,
  helper: H('tunnel-up', undefined, false, true),
});
export const OP_H_TUNNEL_DOWN = hop({ id: 'helper.tunnel-down', title: 'Remove Cloudflare Tunnel connector', risk: 'change', params: [], timeoutMs: 300_000, display: hdisplay('tunnel-down'), helper: H('tunnel-down') });
export const OP_H_SITE_TUNNEL = hop({ id: 'helper.site-tunnel', title: 'Publish site through Cloudflare Tunnel', risk: 'change', params: [P.siteName], timeoutMs: 180_000, display: hdisplay('site-tunnel'), helper: H('site-tunnel') });
export const OP_H_BACKUP_LIST = hop({ id: 'helper.backup-list', title: 'List backups', risk: 'read', params: [P.siteName], timeoutMs: 60_000, display: hdisplay('backup-list'), helper: H('backup-list') });
export const OP_H_BACKUP_NOW = hop({ id: 'helper.backup-now', title: 'Back up site now', risk: 'change', params: [P.siteName], timeoutMs: 7_500_000, display: (a) => `sudo -n ${HELPER_PATH} backup-now ${a[0]}  (frappe backup --with-files → /var/lib/baron/backups/<site>/<time>-manual + manifest)`, helper: H('backup-now') });
export const OP_H_BACKUP_SCHEDULE = hop({
  id: 'helper.backup-schedule',
  title: 'Schedule site backups',
  risk: 'change',
  params: [P.siteName, P.backupHour, P.keepCount, P.keepCount],
  timeoutMs: 120_000,
  display: (a) => (a[1] === 'off' ? `sudo -n ${HELPER_PATH} backup-schedule ${a[0]} off  (timer removed)` : `sudo -n ${HELPER_PATH} backup-schedule ${a.join(' ')}  (systemd timer daily ${a[1]}:00 server time; keep ${a[2]} daily + ${a[3]} weekly)`),
  helper: H('backup-schedule'),
});
export const OP_H_BACKUP_VERIFY = hop({ id: 'helper.backup-verify', title: 'Verify backup', risk: 'read', params: [P.siteName, P.backupId], timeoutMs: 3_600_000, display: hdisplay('backup-verify'), helper: H('backup-verify') });
export const OP_H_BACKUP_READ = hop({ id: 'helper.backup-read', title: 'Download backup file', risk: 'read', params: [P.siteName, P.backupId, P.backupFile], timeoutMs: 0, display: hdisplay('backup-read'), helper: H('backup-read', undefined, true) });
/** Writes only a root-only staging area; nothing is used until backup-upload-finish (approved). Hence no approval per chunk. */
export const OP_H_BACKUP_UPLOAD = hop({ id: 'helper.backup-upload', title: 'Upload backup chunk (staging)', risk: 'read', params: [P.siteName, P.uploadId, P.uploadFile, P.chunk], timeoutMs: 600_000, display: hdisplay('backup-upload'), helper: H('backup-upload', undefined, false, false, true) });
export const OP_H_BACKUP_UPLOAD_FINISH = hop({ id: 'helper.backup-upload-finish', title: 'Accept uploaded backup', risk: 'change', params: [P.siteName, P.uploadId], timeoutMs: 3_600_000, display: (a) => `sudo -n ${HELPER_PATH} backup-upload-finish ${a[0]} ${a[1]}  (verified against its manifest, then kept as <time>-uploaded)`, helper: H('backup-upload-finish') });
export const OP_H_BACKUP_DELETE = hop({ id: 'helper.backup-delete', title: 'Delete backup', risk: 'destructive', params: [P.siteName, P.backupId], timeoutMs: 600_000, display: (a) => `sudo -n ${HELPER_PATH} backup-delete ${a[0]} ${a[1]}  (the backup folder is deleted on the server; refused if a rollback needs it)`, helper: H('backup-delete') });
export const OP_H_SITE_RESTORE = hop({
  id: 'helper.site-restore',
  title: 'Restore site from backup',
  risk: 'destructive',
  params: [P.siteName, P.backupId, P.flag],
  timeoutMs: 600_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-restore ${a[0]} ${a[1]}${a[2] === '1' ? ' --allow-version-label' : ''}  (pre-restore backup; database + files replaced; migrate)`,
  helper: H('site-restore', (a) => ({ pos: [a[0], a[1]], flags: a[2] === '1' ? { 'allow-version-label': true as const } : ({} as Record<string, string | true>) })),
});
export const OP_H_SITE_REMOVE = hop({
  id: 'helper.site-remove',
  title: 'Remove site',
  risk: 'destructive',
  params: [P.siteName, P.flag],
  timeoutMs: 3_600_000,
  display: (a) => `sudo -n ${HELPER_PATH} site-remove ${a[0]}${a[1] === '1' ? ' --delete-data' : ''}  (backup first; containers and network removed${a[1] === '1' ? '; volumes, database and database user DELETED' : '; data volumes kept'})`,
  helper: H('site-remove', (a) => ({ pos: [a[0]], flags: a[1] === '1' ? { 'delete-data': true as const } : ({} as Record<string, string | true>) })),
});

/** Read-only integrity probe (as the SSH user). */
export const OP_HELPER_PROBE = op({
  id: 'helper.probe',
  title: 'Check Baron Helper',
  risk: 'read',
  sudo: false,
  params: [],
  script: HELPER_PROBE_SCRIPT,
  timeoutMs: 60_000,
  display: () => 'stat/sha256 of /opt/baron/bin/baron-helper and /etc/baron; id -nG; sudo -n -l; baron-helper version',
});

/** Install/upgrade the helper (root, sudo password, once per server — not per developer). No keys are involved. */
export const OP_HELPER_INSTALL = op({
  id: 'helper.install',
  title: 'Install Baron Helper',
  risk: 'change',
  sudo: true,
  params: [P.b64, P.hex64, P.uuid, P.sudoUser, P.flag],
  script: HELPER_INSTALL_SCRIPT,
  timeoutMs: 120_000,
  display: (a) =>
    `sudo: install ${HELPER_PATH} (sha256 ${a[1].slice(0, 16)}…, root 0755), /etc/baron/helper.json, empty /etc/baron/docker-config, ` +
    `/etc/sudoers.d/baron-helper (validated with visudo: "${a[3]} ALL=(root) NOPASSWD: ${HELPER_PATH}")${a[4] === '1' ? `; gpasswd -d ${a[3]} docker` : ''}`,
});

/** Remove the helper (root, sudo password): sudoers rule first, keeps the audit log, never changes groups. */
export const OP_HELPER_REMOVE = op({
  id: 'helper.remove',
  title: 'Remove Baron Helper',
  risk: 'destructive',
  sudo: true,
  params: [P.sudoUser],
  script: HELPER_REMOVE_SCRIPT,
  timeoutMs: 60_000,
  display: () => `sudo: rm /etc/sudoers.d/baron-helper ${HELPER_PATH} /etc/baron/helper.json (audit log kept)`,
});

/**
 * Builder resolution on a server with a verified helper: architecture and Node checksum only (as the SSH user, no
 * Docker). The base image digest comes from the helper's OP_H_IMAGETOOLS call.
 */
export const OP_BUILDER_RESOLVE_H = op({
  id: 'builder.resolve.helper',
  title: 'Resolve Node checksum (architecture-aware)',
  risk: 'read',
  sudo: false,
  params: [P.nodeMajor, P.httpsSource],
  script: BUILDER_RESOLVE_HELPER_SCRIPT,
  timeoutMs: 60_000,
  display: (a) => `${a[1]}/latest-v${a[0]}.x/SHASUMS256.txt`,
});

// ---------- Phase 9: backup server (vault), offsite backups, maintenance, applications
const VAULT_NOTE = 'only adds new backups: no read, no delete, no overwrite, no shell';
export const OP_H_VAULT_INIT = hop({
  id: 'helper.vault-init',
  title: 'Prepare backup server',
  risk: 'change',
  params: [],
  timeoutMs: 120_000,
  display: () => `sudo -n ${HELPER_PATH} vault-init  (system account baron-vault, key login only, /var/lib/baron/vault root-only, sudoers rule for "vault-receive" only — it ${VAULT_NOTE})`,
  helper: H('vault-init'),
});
export const OP_H_VAULT_STATUS = hop({ id: 'helper.vault-status', title: 'Backup server status', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('vault-status'), helper: H('vault-status') });
export const OP_H_VAULT_AUTHORIZE = hop({
  id: 'helper.vault-authorize',
  title: 'Authorize a server to send backups',
  risk: 'change',
  params: [P.uuid, P.vaultLabel, P.edPub],
  timeoutMs: 60_000,
  display: (a) => `sudo -n ${HELPER_PATH} vault-authorize ${a[0]} ${a[1]} ssh-ed25519 ${a[2].slice(0, 24)}…  (this key ${VAULT_NOTE})`,
  helper: H('vault-authorize'),
});
export const OP_H_VAULT_REVOKE = hop({ id: 'helper.vault-revoke', title: 'Revoke a server', risk: 'change', params: [P.uuid], timeoutMs: 60_000, display: (a) => `sudo -n ${HELPER_PATH} vault-revoke ${a[0]}  (its key is removed; its backups are kept)`, helper: H('vault-revoke') });
export const OP_H_VAULT_LIST = hop({ id: 'helper.vault-list', title: 'List offsite backups', risk: 'read', params: [P.uuid], timeoutMs: 120_000, display: hdisplay('vault-list'), helper: H('vault-list') });
export const OP_H_VAULT_VERIFY = hop({ id: 'helper.vault-verify', title: 'Verify offsite backup', risk: 'read', params: [P.uuid, P.siteName, P.backupId], timeoutMs: 3_600_000, display: hdisplay('vault-verify'), helper: H('vault-verify') });
export const OP_H_VAULT_READ = hop({ id: 'helper.vault-read', title: 'Download offsite backup file', risk: 'read', params: [P.uuid, P.siteName, P.backupId, P.vaultFile], timeoutMs: 0, display: hdisplay('vault-read'), helper: H('vault-read', undefined, true) });
export const OP_H_VAULT_DELETE = hop({ id: 'helper.vault-delete', title: 'Delete offsite backup', risk: 'destructive', params: [P.uuid, P.siteName, P.backupId], timeoutMs: 600_000, display: hdisplay('vault-delete'), helper: H('vault-delete') });
export const OP_H_VAULT_RETENTION = hop({
  id: 'helper.vault-retention',
  title: 'Set offsite retention',
  risk: 'change',
  params: [P.vaultKeep, P.vaultKeep],
  timeoutMs: 600_000,
  display: (a) => `sudo -n ${HELPER_PATH} vault-retention ${a[0]} ${a[1]}  (keep the newest backup of the last ${a[0]} days and ${a[1]} months, the newest one, and everything younger than a day; older ones are deleted now)`,
  helper: H('vault-retention'),
});
export const OP_H_OFFSITE_KEY = hop({ id: 'helper.offsite-key', title: 'Create offsite key', risk: 'change', params: [], timeoutMs: 60_000, display: () => `sudo -n ${HELPER_PATH} offsite-key  (ed25519 key of this server, root-only, created once)`, helper: H('offsite-key') });
export const OP_H_OFFSITE_CONFIG = hop({
  id: 'helper.offsite-config',
  title: 'Configure offsite backups',
  risk: 'change',
  params: [P.host, P.port, P.vaultLabel],
  timeoutMs: 120_000,
  display: (a) => `sudo -n ${HELPER_PATH} offsite-config ${a[0]} ${a[1]} ${a[2]}  (pinned host key + encryption key on stdin → root-only files; then a test connection)`,
  helper: H('offsite-config', undefined, false, true),
});
export const OP_H_OFFSITE_STATUS = hop({ id: 'helper.offsite-status', title: 'Offsite backup status', risk: 'read', params: [], timeoutMs: 60_000, display: hdisplay('offsite-status'), helper: H('offsite-status') });
export const OP_H_OFFSITE_TEST = hop({ id: 'helper.offsite-test', title: 'Test backup server connection', risk: 'read', params: [], timeoutMs: 120_000, display: hdisplay('offsite-test'), helper: H('offsite-test') });
export const OP_H_OFFSITE_PUSH = hop({
  id: 'helper.offsite-push',
  title: 'Send backups to the backup server',
  risk: 'change',
  params: [P.offsiteScope, P.backupIdOrEmpty],
  timeoutMs: 120_000,
  display: (a) => `sudo -n ${HELPER_PATH} offsite-push ${a[0]}${a[1] ? ` --backup ${a[1]}` : ''}  (encrypted with gpg AES-256, then handed to the backup server)`,
  helper: H('offsite-push', (a) => ({ pos: [a[0]], flags: a[1] ? { backup: a[1] } : ({} as Record<string, string | true>) })),
});
export const OP_H_OFFSITE_DISABLE = hop({ id: 'helper.offsite-disable', title: 'Disable offsite backups', risk: 'change', params: [], timeoutMs: 60_000, display: () => `sudo -n ${HELPER_PATH} offsite-disable  (key, pinned host key and encryption key removed from this server; backups already sent stay on the backup server)`, helper: H('offsite-disable') });
export const OP_H_BACKUP_IMPORT = hop({
  id: 'helper.backup-import',
  title: 'Accept uploaded offsite backup',
  risk: 'change',
  params: [P.siteName, P.uploadId],
  timeoutMs: 3_600_000,
  display: (a) => `sudo -n ${HELPER_PATH} backup-import ${a[0]} ${a[1]}  (decrypted here with the key sent on stdin, verified against its manifest, kept as <time>-uploaded)`,
  helper: H('backup-import', undefined, false, true),
});
export const OP_H_BACKUP_COPY = hop({ id: 'helper.backup-copy', title: 'Copy backup to another site', risk: 'change', params: [P.siteName, P.backupId, P.siteName], timeoutMs: 1_800_000, display: (a) => `sudo -n ${HELPER_PATH} backup-copy ${a[0]} ${a[1]} ${a[2]}  (verified copy, kept as <time>-uploaded of ${a[2]})`, helper: H('backup-copy') });
export const OP_H_SITE_CHECK = hop({ id: 'helper.site-check', title: 'Check site', risk: 'read', params: [P.siteName], timeoutMs: 600_000, display: hdisplay('site-check'), helper: H('site-check') });
export const OP_H_SITE_MAINT = hop({ id: 'helper.site-maint', title: 'Site maintenance', risk: 'change', params: [P.siteName, P.maintAction], timeoutMs: 900_000, display: hdisplay('site-maint'), helper: H('site-maint') });
export const OP_H_SITE_MIGRATE = hop({ id: 'helper.site-migrate', title: 'Migrate site', risk: 'change', params: [P.siteName], timeoutMs: 120_000, display: (a) => `sudo -n ${HELPER_PATH} site-migrate ${a[0]}  (backup first; worker and scheduler stopped; frappe migrate; on failure the site stays stopped)`, helper: H('site-migrate') });
export const OP_H_SITE_APP_INSTALL = hop({ id: 'helper.site-app-install', title: 'Install application on site', risk: 'change', params: [P.siteName, P.pkg], timeoutMs: 120_000, display: (a) => `sudo -n ${HELPER_PATH} site-app-install ${a[0]} ${a[1]}  (backup first; frappe install-app ${a[1]} — the app must be in the site's image)`, helper: H('site-app-install') });
export const OP_H_SITE_APP_UNINSTALL = hop({ id: 'helper.site-app-uninstall', title: 'Remove application from site', risk: 'destructive', params: [P.siteName, P.pkg], timeoutMs: 120_000, display: (a) => `sudo -n ${HELPER_PATH} site-app-uninstall ${a[0]} ${a[1]}  (backup first; frappe uninstall-app ${a[1]} DELETES its tables and records)`, helper: H('site-app-uninstall') });

// ---------- Phase 10: the same image on another server, dev sites, staging copies
export const OP_H_IMAGE_EXPORT = hop({ id: 'helper.image-export', title: 'Export image for another server', risk: 'change', params: [P.hash12], timeoutMs: 7_500_000, display: (a) => `sudo -n ${HELPER_PATH} image-export ${a[0]}  (docker image save baron/frappe:${a[0]} | gzip → /var/lib/baron/images/, root-only, with its build manifest)`, helper: H('image-export') });
export const OP_H_IMAGE_READ = hop({ id: 'helper.image-read', title: 'Download exported image', risk: 'read', params: [P.hash12, P.imageKind], timeoutMs: 0, display: hdisplay('image-read'), helper: H('image-read', undefined, true) });
/** Writes only a root-only staging area; nothing is loaded before image-import (approved). */
export const OP_H_IMAGE_UPLOAD = hop({ id: 'helper.image-upload', title: 'Upload image chunk (staging)', risk: 'read', params: [P.hash12, P.imageKind, P.chunk], timeoutMs: 600_000, display: hdisplay('image-upload'), helper: H('image-upload', undefined, false, false, true) });
export const OP_H_IMAGE_IMPORT = hop({ id: 'helper.image-import', title: 'Load transferred image', risk: 'change', params: [P.hash12, P.hex64], timeoutMs: 7_500_000, display: (a) => `sudo -n ${HELPER_PATH} image-import ${a[0]} ${a[1].slice(0, 16)}…  (checksum, the archive must hold exactly baron/frappe:${a[0]}; docker image load; Baron labels and image id checked)`, helper: H('image-import') });
export const OP_H_IMAGE_EXPORT_DROP = hop({ id: 'helper.image-export-drop', title: 'Delete exported image file', risk: 'change', params: [P.hash12], timeoutMs: 120_000, display: hdisplay('image-export-drop'), helper: H('image-export-drop') });
export const OP_H_SITE_DEV = hop({ id: 'helper.site-dev', title: 'Make dev site', risk: 'change', params: [P.siteName, P.appsList], timeoutMs: 1_800_000, display: (a) => `sudo -n ${HELPER_PATH} site-dev ${a[0]} ${a[1]}  (working copies of ${a[1]} from the image → ~/baron-dev/; mounted into the site; gunicorn --reload; developer_mode 1)`, helper: H('site-dev') });
export const OP_H_SITE_DEV_BUILD = hop({ id: 'helper.site-dev-build', title: 'Build assets of the dev apps', risk: 'change', params: [P.siteName], timeoutMs: 1_900_000, display: (a) => `sudo -n ${HELPER_PATH} site-dev-build ${a[0]}  (frappe build --app <each dev app>)`, helper: H('site-dev-build') });
export const OP_H_SITE_STAGING = hop({ id: 'helper.site-staging', title: 'Staging mode', risk: 'change', params: [P.siteName, P.onOff], timeoutMs: 600_000, display: (a) => `sudo -n ${HELPER_PATH} site-staging ${a[0]} ${a[1]}  (${a[1] === 'on' ? 'mute_emails 1 + scheduler off, kept after every restore' : 'mails and scheduler back on'})`, helper: H('site-staging') });

export const CATALOG: ReadonlyMap<string, OpSpec> = new Map(
  [
    OP_TEST, OP_PREFLIGHT, OP_DOCKER_INVENTORY, OP_DOCKER_LOGS, OP_DOCKER_EVENTS, OP_INSTALL_CHECK, OP_JOB_STATUS, OP_JOBS_LIST,
    OP_PROFILES_LIST, OP_PROFILE_READ, OP_BUILDER_RESOLVE, OP_PROFILE_SAVE,
    OP_BARON_INSPECT, OP_KEYS_STATUS, OP_HOSTKEY_SCAN, OP_GIT_CHECK, OP_HOSTKEY_PIN, OP_KEY_CREATE, OP_KEY_ROTATE, OP_KEY_DELETE,
    OP_CONTAINER_START, OP_CONTAINER_STOP, OP_CONTAINER_RESTART, OP_INSTALL_RUN, OP_BARON_PREPARE, OP_STATE_CAS,
    OP_CONTAINER_RM, OP_IMAGE_RM, OP_NETWORK_RM, OP_VOLUME_RM,
    OP_H_VERSION, OP_H_DOCKER_INFO, OP_H_INVENTORY, OP_H_EVENTS, OP_H_LOGS, OP_H_IMAGETOOLS, OP_H_AUDIT_TAIL,
    OP_H_CONTAINER_START, OP_H_CONTAINER_STOP, OP_H_CONTAINER_RESTART, OP_H_CONTAINER_RM, OP_H_IMAGE_RM, OP_H_NETWORK_RM,
    OP_H_VOLUME_RM, OP_H_EXEC_SHELL, OP_H_BUILD_START, OP_H_BUILD_STATUS, OP_H_BUILD_LOG, OP_H_BUILD_CANCEL, OP_H_BUILDER_PRUNE, OP_H_SITE_LIST, OP_H_SITE_STATUS, OP_H_SITE_LOG, OP_H_SITE_CREATE,
    OP_H_SITE_START, OP_H_SITE_STOP, OP_H_SITE_RESTART, OP_H_SITE_REMOVE, OP_H_PROXY_STATUS, OP_H_SITE_DOMAIN, OP_H_SITE_DOMAIN_REMOVE,
    OP_H_SITE_UPDATE, OP_H_SITE_ROLLBACK, OP_H_SITE_RESIZE, OP_H_IMAGES_UNUSED, OP_H_BACKUP_LIST, OP_H_BACKUP_NOW, OP_H_BACKUP_SCHEDULE,
    OP_H_BACKUP_VERIFY, OP_H_BACKUP_READ, OP_H_BACKUP_UPLOAD, OP_H_BACKUP_UPLOAD_FINISH, OP_H_SITE_RESTORE, OP_H_BACKUP_DELETE,
    OP_H_MONITOR, OP_H_SITE_LOGS, OP_H_SITE_APPLOGS, OP_H_SITE_APPLOG, OP_H_TUNNEL_UP, OP_H_TUNNEL_DOWN, OP_H_SITE_TUNNEL,
    OP_H_VAULT_INIT, OP_H_VAULT_STATUS, OP_H_VAULT_AUTHORIZE, OP_H_VAULT_REVOKE, OP_H_VAULT_LIST, OP_H_VAULT_VERIFY, OP_H_VAULT_READ,
    OP_H_VAULT_DELETE, OP_H_VAULT_RETENTION, OP_H_OFFSITE_KEY, OP_H_OFFSITE_CONFIG, OP_H_OFFSITE_STATUS, OP_H_OFFSITE_TEST, OP_H_OFFSITE_PUSH,
    OP_H_OFFSITE_DISABLE, OP_H_BACKUP_IMPORT, OP_H_BACKUP_COPY, OP_H_SITE_CHECK, OP_H_SITE_MAINT, OP_H_SITE_MIGRATE, OP_H_SITE_APP_INSTALL,
    OP_H_SITE_APP_UNINSTALL, OP_H_IMAGE_EXPORT, OP_H_IMAGE_READ, OP_H_IMAGE_UPLOAD, OP_H_IMAGE_IMPORT, OP_H_IMAGE_EXPORT_DROP, OP_H_SITE_DEV,
    OP_H_SITE_DEV_BUILD, OP_H_SITE_STAGING,
    OP_HELPER_PROBE, OP_HELPER_INSTALL, OP_HELPER_REMOVE, OP_BUILDER_RESOLVE_H,
  ].map((o) => [o.id, o]),
);

/** True when `o` is the catalog entry itself (same object, unmodified script). */
export function isCatalogued(o: OpSpec): boolean {
  const known = CATALOG.get(o.id);
  return !!known && known === o && known.script === o.script && known.helper === o.helper;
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
