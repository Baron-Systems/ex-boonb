/* eslint-disable */
// Stateful fake `docker` CLI for integration tests (runs on the disposable test sshd only).
// Supports exactly the subcommands Baron uses. State lives in $FAKE_DOCKER_DIR/state.json; events are appended to events.log.
'use strict';
const fs = require('fs');
const path = require('path');

const DIR = process.env.FAKE_DOCKER_DIR;
const STATE = path.join(DIR, 'state.json');
const EVENTS = path.join(DIR, 'events.log');
const H = (c) => c.repeat(64);

function initial() {
  const img = (n, repo, tag, size) => ({ id: `sha256:${H(n)}`, repo, tag, size });
  return {
    images: [img('1', 'mariadb', '10.11', '400MB'), img('2', 'baron/frappe', 'v16', '1.2GB'), img('3', 'busybox', 'latest', '4MB'), img('4', 'old/unused', '1.0', '90MB')],
    networks: [
      { id: H('b'), name: 'bridge', driver: 'bridge' },
      { id: H('c'), name: 'host', driver: 'host' },
      { id: H('d'), name: 'none', driver: 'null' },
      { id: H('e'), name: 'shared_db', driver: 'bridge' },
      { id: H('f'), name: 'site_a', driver: 'bridge' },
      { id: H('9'), name: 'unused_net', driver: 'bridge' },
    ],
    volumes: [{ name: 'dbdata' }, { name: 'orphan_vol' }],
    containers: [
      { id: H('a'), name: 'mariadb', image: 'mariadb:10.11', imageId: `sha256:${H('1')}`, state: 'running', restart: 'unless-stopped', labels: { 'com.docker.compose.project': 'infra', 'com.docker.compose.service': 'db' }, networks: ['shared_db'], volumes: ['dbdata'] },
      { id: H('b'), name: 'site-a-backend', image: 'baron/frappe:v16', imageId: `sha256:${H('2')}`, state: 'running', restart: 'unless-stopped', labels: { 'com.docker.compose.project': 'site-a', 'com.docker.compose.service': 'backend' }, networks: ['shared_db', 'site_a'], volumes: [] },
      { id: H('c'), name: 'site-b-backend', image: 'baron/frappe:v16', imageId: `sha256:${H('2')}`, state: 'running', restart: 'unless-stopped', labels: { 'com.docker.compose.project': 'site-b', 'com.docker.compose.service': 'backend' }, networks: ['shared_db'], volumes: [] },
      { id: H('d'), name: 'old-tool', image: 'busybox:latest', imageId: `sha256:${H('3')}`, state: 'exited', restart: 'no', labels: {}, networks: ['bridge'], volumes: [] },
    ],
  };
}

function load() {
  try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { const s = initial(); save(s); return s; }
}
function save(s) { fs.writeFileSync(STATE, JSON.stringify(s)); }
function event(type, action, actor) { fs.appendFileSync(EVENTS, JSON.stringify({ Type: type, Action: action, Actor: { ID: actor } }) + '\n'); }
function out(x) { process.stdout.write(x); }
function fail(msg, code = 1) { process.stderr.write(msg + '\n'); process.exit(code); }
function target(args) { const i = args.indexOf('--'); return i >= 0 ? args[i + 1] : args[args.length - 1]; }

const argv = process.argv.slice(2);
const s = load();
const labelsStr = (o) => Object.entries(o).map(([k, v]) => `${k}=${v}`).join(',');
const findC = (ref) => s.containers.find((c) => c.id === ref || c.id.startsWith(ref) || c.name === ref);
function inspectContainers(ids) {
  out(JSON.stringify(ids.map(findC).filter(Boolean).map((c) => ({
    Id: c.id, Name: '/' + c.name, Image: c.imageId,
    State: { Status: c.state, Running: c.state === 'running', StartedAt: '2026-11-23T10:00:00Z', ExitCode: 0 },
    Config: { Image: c.image, Labels: c.labels, Env: ['DB_PASSWORD=hunter2-env', 'TZ=UTC'] },
    HostConfig: { RestartPolicy: { Name: c.restart } },
    NetworkSettings: { Networks: Object.fromEntries(c.networks.map((n) => [n, {}])), Ports: {} },
    Mounts: c.volumes.map((v) => ({ Type: 'volume', Name: v })),
  }))) + '\n');
}

switch (argv[0]) {
  case 'version': out('{"Client":{"Version":"27.3.1"},"Server":{"Version":"27.3.1"}}\n'); break;
  case 'info':
    out(JSON.stringify({ Containers: s.containers.length, ContainersRunning: s.containers.filter((c) => c.state === 'running').length, Images: s.images.length, Driver: 'overlay2', DockerRootDir: '/var/lib/docker', CgroupVersion: '2', SecurityOptions: ['name=seccomp'] }) + '\n');
    break;
  case 'compose': out('2.29.7\n'); break;
  case 'ps':
    if (argv.includes('-aq') || argv.includes('-q')) { out(s.containers.map((c) => c.id).join('\n') + '\n'); break; }
    for (const c of s.containers) out(JSON.stringify({ ID: c.id, Names: c.name, Image: c.image, State: c.state, Status: c.state === 'running' ? 'Up 2 hours' : 'Exited (0) 1 day ago', Ports: '', Labels: labelsStr(c.labels), Networks: c.networks.join(',') }) + '\n');
    break;
  case 'inspect': {
    const ids = argv.slice(1).filter((a) => !a.startsWith('-'));
    inspectContainers(ids);
    break;
  }
  case 'container':
    if (argv[1] === 'inspect') {
      const ids = argv.slice(2).filter((a) => !a.startsWith('-'));
      inspectContainers(ids);
      if (ids.some((i) => !findC(i))) process.exit(1);
      break;
    }
    if (argv[1] === 'rm') {
      const c = findC(target(argv)); if (!c) fail('Error: No such container');
      if (c.state === 'running') fail('Error response from daemon: cannot remove container: container is running');
      s.containers = s.containers.filter((x) => x !== c); save(s); event('container', 'destroy', c.id); out(c.id.slice(0, 12) + '\n'); break;
    }
    fail('unsupported container subcommand');
    break;
  case 'image':
    if (argv[1] === 'ls') { for (const i of s.images) out(JSON.stringify({ ID: i.id, Repository: i.repo, Tag: i.tag, Size: i.size, CreatedSince: '3 weeks ago' }) + '\n'); break; }
    if (argv[1] === 'inspect') { const img = s.images.find((i) => i.id === target(argv)); if (!img) fail('Error: No such image'); out(JSON.stringify([{ Id: img.id }]) + '\n'); break; }
    if (argv[1] === 'rm') {
      const ref = target(argv); const img = s.images.find((i) => i.id === ref);
      if (!img) fail(`Error: No such image: ${ref}`);
      if (s.containers.some((c) => c.imageId === img.id)) fail('Error response from daemon: conflict: unable to delete (image is being used)');
      s.images = s.images.filter((i) => i !== img); save(s); event('image', 'delete', img.id); out(`Deleted: ${img.id}\n`); break;
    }
    fail('unsupported image subcommand');
    break;
  case 'network':
    if (argv[1] === 'ls') { for (const n of s.networks) out(JSON.stringify({ ID: n.id, Name: n.name, Driver: n.driver, Scope: 'local', Internal: 'false', Labels: '' }) + '\n'); break; }
    if (argv[1] === 'inspect') { const n = s.networks.find((x) => x.id === target(argv)); if (!n) fail('Error: No such network'); out(JSON.stringify([{ Id: n.id, Name: n.name }]) + '\n'); break; }
    if (argv[1] === 'rm') {
      const ref = target(argv); const n = s.networks.find((x) => x.id === ref || x.name === ref);
      if (!n) fail(`Error: No such network: ${ref}`);
      if (s.containers.some((c) => c.networks.includes(n.name))) fail('Error response from daemon: network has active endpoints');
      s.networks = s.networks.filter((x) => x !== n); save(s); event('network', 'destroy', n.id); out(n.name + '\n'); break;
    }
    fail('unsupported network subcommand');
    break;
  case 'volume':
    if (argv[1] === 'ls') { for (const v of s.volumes) out(JSON.stringify({ Name: v.name, Driver: 'local', Labels: '' }) + '\n'); break; }
    if (argv[1] === 'inspect') { const v = s.volumes.find((x) => x.name === target(argv)); if (!v) fail('Error: No such volume'); out(JSON.stringify([{ Name: v.name }]) + '\n'); break; }
    if (argv[1] === 'rm') {
      const ref = target(argv); const v = s.volumes.find((x) => x.name === ref);
      if (!v) fail(`Error: No such volume: ${ref}`);
      if (s.containers.some((c) => c.volumes.includes(v.name))) fail('Error response from daemon: volume is in use');
      s.volumes = s.volumes.filter((x) => x !== v); save(s); event('volume', 'destroy', v.name); out(v.name + '\n'); break;
    }
    fail('unsupported volume subcommand');
    break;
  case 'stats':
    for (const c of s.containers.filter((x) => x.state === 'running')) out(JSON.stringify({ ID: c.id.slice(0, 12), Name: c.name, CPUPerc: '0.50%', MemUsage: '120MiB / 7.6GiB', MemPerc: '1.5%', NetIO: '1kB / 1kB', BlockIO: '0B / 0B' }) + '\n');
    break;
  case 'start': case 'stop': case 'restart': {
    const c = findC(target(argv)); if (!c) fail('Error: No such container');
    c.state = argv[0] === 'stop' ? 'exited' : 'running'; save(s); event('container', argv[0], c.id); out(c.id.slice(0, 12) + '\n'); break;
  }
  case 'logs': {
    const c = findC(target(argv)); if (!c) fail('Error: No such container');
    const ti = argv.indexOf('--tail'); const tail = ti >= 0 && argv[ti + 1] !== 'all' ? Number(argv[ti + 1]) : 50;
    let n = 0;
    const line = () => `2026-11-23T10:00:${String(n % 60).padStart(2, '0')}.000000000Z ${c.name} log line ${n++}${n === 3 ? ' db_password=hunter2' : ''}\n`;
    for (let i = 0; i < tail; i++) out(line());
    if (argv.includes('--follow')) setInterval(() => out(line()), 150);
    break;
  }
  case 'events': {
    let pos = fs.existsSync(EVENTS) ? fs.statSync(EVENTS).size : 0;
    setInterval(() => {
      if (!fs.existsSync(EVENTS)) return;
      const size = fs.statSync(EVENTS).size;
      if (size > pos) {
        const fd = fs.openSync(EVENTS, 'r'); const buf = Buffer.alloc(size - pos); fs.readSync(fd, buf, 0, buf.length, pos); fs.closeSync(fd);
        pos = size; out(buf.toString());
      }
    }, 100);
    break;
  }
  default:
    fail(`fake docker: unsupported command ${argv.join(' ')}`, 125);
}
