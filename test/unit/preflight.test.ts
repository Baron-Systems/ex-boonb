import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { DEFAULTS } from '../../src/core/config/settings';
import { evaluate, summarise } from '../../src/preflight/evaluate';
import { parseProbe, splitSections } from '../../src/preflight/parse';
import { PROBE_SCRIPT } from '../../src/preflight/probeScript';
import { CATALOG, isCatalogued, OP_PREFLIGHT, OP_TEST } from '../../src/ops/catalog';

const fixture = (name: string) => readFileSync(path.resolve(__dirname, '../../../test/fixtures', name), 'utf8');
const T = DEFAULTS.thresholds;

/** Build probe output from section map (only sections given). */
function probe(sections: Record<string, [string, number?]>): string {
  return Object.entries(sections)
    .map(([n, [out, rc = 0]]) => `@@BARON@@ begin ${n}\n${out}\n\n@@BARON@@ end ${n} ${rc}`)
    .join('\n');
}

const GiB = 1024 * 1024; // kB per GiB
const base = (over: Record<string, [string, number?]> = {}) =>
  probe({
    probe: ['1'],
    os: ['NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_CODENAME=noble'],
    arch: ['x86_64'],
    cpu: ['4'],
    meminfo: [`MemTotal:       ${16 * GiB} kB\nMemAvailable:   ${12 * GiB} kB\nSwapTotal:      ${2 * GiB} kB\nSwapFree:       ${2 * GiB} kB`],
    df: ['Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/sda1 160000000000 40000000000 120000000000 25% /'],
    id: ['uid=1001(baron) gid=1001(baron) groups=1001(baron),998(docker)'],
    timesync: ['NTPSynchronized=yes\nTimezone=Etc/UTC'],
    listen: ['LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 4096 [::]:22 [::]:*'],
    services: [['active', 'active', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive'].join('\n'), 3],
    docker_path: ['/usr/bin/docker'],
    docker_version: ['{"Client":{"Version":"27.3.1"},"Server":{"Version":"27.3.1"}}'],
    compose_version: ['2.29.7'],
    compose_v1: ['', 1],
    docker_info: ['{"Containers":2,"ContainersRunning":1,"Images":3,"Driver":"overlay2","DockerRootDir":"/var/lib/docker","CgroupVersion":"2","SecurityOptions":["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"]}'],
    docker_ps: [
      '{"ID":"a1","Names":"mariadb","Image":"mariadb:10.11","State":"running","Status":"Up 2 days","Ports":"3306/tcp","Labels":"","Networks":"db"}\n' +
        '{"ID":"b2","Names":"old-erp","Image":"frappe/erpnext:v15","State":"exited","Status":"Exited (0) 3 weeks ago","Ports":"","Labels":"","Networks":"bridge"}',
    ],
    docker_networks: ['{"ID":"n1","Name":"bridge","Driver":"bridge","Scope":"local","Internal":"false"}\n{"ID":"n2","Name":"db","Driver":"bridge","Scope":"local","Internal":"true"}'],
    docker_volumes: ['{"Name":"mariadb_data","Driver":"local","Labels":""}'],
    baron_state: ['cat: /opt/baron/state.json: No such file or directory', 1],
    benches: ['find: \'/home/other\': Permission denied\n/home/frappe/frappe-bench/sites/common_site_config.json', 1],
    ...over,
  });

const status = (out: string, id: string, t = T) => evaluate(parseProbe(out), t).find((c) => c.id === id)?.status;

suite('Remote operation safety', () => {
  // Patterns that would change server state. Read-only operations must contain none of them.
  const FORBIDDEN: [string, RegExp][] = [
    ['sudo', /\bsudo\b/],
    ['package managers', /(^|[\s;&|(])(apt|apt-get|snap|yum|dnf|pip3?|npm|curl|wget)\s+\w|\bdpkg\s+-(i|r|P|-install|-remove|-purge|-configure)\b/m],
    ['file writes', /(^|[^0-9&2<])>{1,2}\s*(?!\/dev\/null)[^&\s]|\btee\b/m],
    ['deletion/moves', /(^|[\s;&|])(rm|rmdir|mv|cp|dd|truncate|shred|mkfs|chmod|chown|ln|install|touch|mkdir|usermod)\s/m],
    ['service changes', /systemctl\s+(start|stop|restart|reload|enable|disable|mask|daemon-reload|kill)|(?<!command -v )systemd-run\b/],
    ['docker mutations', /docker\s+(run|rm|rmi|stop|start|restart|kill|pull|push|build|create|exec|update|container\s+(rm|stop|start|restart|prune|kill)|image\s+(rm|prune|pull)|network\s+(create|rm|connect|disconnect|prune)|volume\s+(create|rm|prune)|system\s+prune|compose\s+(up|down|rm|pull|build|start|stop|restart))\b/],
    ['users/firewall', /\b(useradd|usermod|passwd|ufw|iptables|nft)\b/],
    // Streaming ops may only signal their own background child (watchdog).
    ['reboot/kill', /\b(reboot|shutdown|halt|poweroff|pkill|killall)\b|\bkill\b(?! (-0 )?"\$child")/],
    ['eval/exec', /\b(eval|exec|source)\b/],
  ];

  test('read ops may call baron-helper only with read verbs', () => {
    for (const op of [...CATALOG.values()].filter((o) => o.risk === 'read' && !o.helper)) {
      for (const m of op.script.matchAll(/sudo -n \S*baron-helper (\S+)/g)) {
        assert.ok(['version', 'imagetools-inspect'].includes(m[1]), `${op.id}: ${m[0]}`);
      }
    }
  });

  for (const op of [...CATALOG.values()].filter((o) => o.risk === 'read')) {
    for (const [what, re] of FORBIDDEN) {
      test(`read op ${op.id} contains no ${what}`, () => {
        // The only permitted removal in a read op: its own mktemp -d scratch directory, in the EXIT trap.
        let scoped = /mktemp -d \/tmp\/baron-[a-z]+\.XXXXXX/.test(op.script) ? op.script.replace(`rm -rf -- "$tmp"`, '') : op.script;
        // Phase 4d.0: the only sudo a read op may use is listing its own rules (no password) and baron-helper READ verbs.
        scoped = scoped.replace(/sudo -n -l\b/g, '').replace(/sudo -n \$\{?HELPER_PATH\}?|sudo -n \/opt\/baron\/bin\/baron-helper (version|imagetools-inspect)\b/g, '');
        assert.doesNotMatch(scoped, re);
      });
    }
  }

  test('every probe command runs under timeout', () => {
    const calls = PROBE_SCRIPT.split('\n').filter((l) => l.startsWith('sec '));
    assert.ok(calls.length >= 20);
    assert.match(PROBE_SCRIPT, /timeout 20 "\$@"/);
  });

  test('catalog rejects unknown or modified operations', () => {
    assert.ok(isCatalogued(OP_TEST));
    assert.ok(isCatalogued(OP_PREFLIGHT));
    assert.ok(!isCatalogued({ ...OP_TEST, script: OP_TEST.script + 'rm -rf /\n' }));
    assert.ok(!isCatalogued({ ...OP_TEST }), 'a copy is not the catalog entry');
    assert.ok(!isCatalogued({ ...OP_TEST, id: 'other' }));
  });
});

suite('Preflight parse + evaluate', () => {
  test('real probe output from an Ubuntu 24.04 machine without Docker', () => {
    const out = fixture('probe-local-nodocker.txt');
    assert.equal(splitSections(out).size, 26);
    const f = parseProbe(out);
    assert.equal(f.probeVersion, 1);
    assert.equal(f.os.id, 'ubuntu');
    assert.equal(f.hostname, 'testhost');
    assert.ok((f.cpu.cores ?? 0) > 0);
    assert.ok((f.mem.totalBytes ?? 0) > 0);
    assert.ok(f.disks.some((d) => d.mount === '/'));
    assert.ok(f.listeners.length > 0);
    assert.equal(f.docker.installed, false);
    assert.equal(f.docker.accessible, false);
    assert.ok(f.user.groups.includes('sudo'));
    const checks = evaluate(f, T);
    assert.equal(checks.find((c) => c.id === 'docker')?.status, 'warn');
    assert.equal(checks.find((c) => c.id === 'compose'), undefined);
  });

  test('healthy Docker host', () => {
    const f = parseProbe(base());
    assert.equal(f.docker.accessible, true);
    assert.equal(f.docker.serverVersion, '27.3.1');
    assert.equal(f.docker.containers.length, 2);
    assert.equal(f.docker.networks[1].internal, true);
    assert.equal(f.services.docker, 'active');
    assert.deepEqual(f.benchConfigs, ['/home/frappe/frappe-bench/sites/common_site_config.json']);
    const checks = evaluate(f, T);
    const s = summarise(checks);
    assert.equal(s.fail, 0);
    for (const id of ['os', 'arch', 'cpu', 'ram', 'disk', 'docker', 'compose', 'storage', 'ports', 'time']) {
      assert.equal(checks.find((c) => c.id === id)?.status, 'pass', id);
    }
    assert.match(checks.find((c) => c.id === 'databases')!.detail, /mariadb/);
    assert.match(checks.find((c) => c.id === 'frappe')!.detail, /frappe-bench/);
  });

  test('OS support: Ubuntu 22.04/24.04 pass, other Ubuntu warn, others fail', () => {
    assert.equal(status(base({ os: ['ID=ubuntu\nVERSION_ID="22.04"'] }), 'os'), 'pass');
    assert.equal(status(base({ os: ['ID=ubuntu\nVERSION_ID="20.04"'] }), 'os'), 'warn');
    assert.equal(status(base({ os: ['ID=debian\nVERSION_ID="12"'] }), 'os'), 'fail');
  });

  test('RAM tiers follow configurable thresholds', () => {
    const ram = (gb: number) => base({ meminfo: [`MemTotal: ${Math.round(gb * GiB)} kB\nMemAvailable: ${GiB} kB\nSwapTotal: 0 kB\nSwapFree: 0 kB`] });
    assert.equal(status(ram(1.9), 'ram'), 'fail');
    assert.equal(status(ram(3.8), 'ram'), 'warn'); // a "4 GB" VPS
    assert.equal(status(ram(7.7), 'ram'), 'pass'); // an "8 GB" VPS
    assert.equal(status(ram(7.7), 'ram', { ...T, recommendedRamGB: 16 }), 'warn');
    assert.equal(status(ram(3.8), 'swap'), 'warn');
  });

  test('disk thresholds use the filesystem holding Docker data', () => {
    const out = base({
      df: ['Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/sda1 50000000000 45000000000 5000000000 90% /\n/dev/sdb1 500000000000 1000 499000000000 1% /var/lib/docker'],
    });
    assert.equal(status(out, 'disk'), 'pass');
    assert.equal(status(base({ df: ['h\n/dev/sda1 50000000000 45000000000 5000000000 90% /'] }), 'disk'), 'fail');
  });

  test('docker present but not accessible → warn, containers not listed', () => {
    const out = base({
      docker_version: ['{"Client":{"Version":"27.3.1"},"Server":null}\npermission denied while trying to connect to the Docker daemon socket', 1],
      docker_info: ['{"ServerErrors":["permission denied while trying to connect"]}', 1],
      docker_ps: ['permission denied while trying to connect to the Docker daemon socket', 1],
    });
    const f = parseProbe(out);
    assert.equal(f.docker.accessible, false);
    assert.match(f.docker.accessError!, /permission denied/);
    assert.deepEqual(f.docker.containers, []);
    assert.equal(status(out, 'docker'), 'warn');
  });

  test('old Docker / missing compose v2 / ports 80-443 in use', () => {
    assert.equal(status(base({ docker_version: ['{"Client":{"Version":"20.10.24"},"Server":{"Version":"20.10.24"}}'] }), 'docker'), 'warn');
    assert.equal(status(base({ compose_version: ['docker: \'compose\' is not a docker command.', 1], compose_v1: ['/usr/bin/docker-compose'] }), 'compose'), 'warn');
    const busy = base({
      listen: ['LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\nLISTEN 0 511 *:443 *:*'],
      services: [['active', 'active', 'active', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive', 'inactive'].join('\n'), 3],
    });
    const c = evaluate(parseProbe(busy), T).find((x) => x.id === 'ports')!;
    assert.equal(c.status, 'warn');
    assert.match(c.detail, /nginx \(host service\)/);
    assert.match(c.hint!, /never stop it automatically/);
  });

  test('root login is flagged; truncated sections are ignored', () => {
    assert.equal(status(base({ id: ['uid=0(root) gid=0(root) groups=0(root)'] }), 'user'), 'warn');
    const f = parseProbe(base() + '\n@@BARON@@ begin broken\npartial output without end');
    assert.equal(f.os.id, 'ubuntu');
  });
});
