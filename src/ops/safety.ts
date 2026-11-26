import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { BaronError } from '../core/errors';
import { Logger } from '../core/logger';
import { ServerRecord } from '../core/model/server';
import type { Impact } from '../docker/impact';
import type { Prompter } from '../ui/prompter';
import { Approval } from './approval';
import { OpSpec } from './catalog';

export interface AuditEntry {
  ts: string;
  serverId: string;
  server: string;
  environment: string;
  op: string;
  risk: string;
  command: string;
  target: string;
  outcome: 'approved' | 'declined' | 'blocked' | 'succeeded' | 'failed';
  detail?: string;
}

/** Append-only local audit log (JSONL, 0600, redacted). */
export class AuditLog {
  constructor(
    private readonly file: string,
    private readonly logger: Logger,
  ) {}

  get path(): string {
    return this.file;
  }

  async append(e: AuditEntry): Promise<void> {
    const line = this.logger.redactor.redact(JSON.stringify(e)) + '\n';
    await fs.mkdir(path.dirname(this.file), { recursive: true });
    await fs.appendFile(this.file, line, { mode: 0o600 });
  }

  async read(limit = 200): Promise<AuditEntry[]> {
    const text = await fs.readFile(this.file, 'utf8').catch(() => '');
    return text
      .split('\n')
      .filter(Boolean)
      .slice(-limit)
      .map((l) => {
        try {
          return JSON.parse(l) as AuditEntry;
        } catch {
          return undefined;
        }
      })
      .filter((x): x is AuditEntry => !!x);
  }
}

export interface ApprovalRequest {
  server: ServerRecord;
  op: OpSpec;
  args: readonly string[];
  /** What is acted on, e.g. "container web-1 (nginx:1.27)". */
  target: string;
  /** Name the user must type when typed confirmation is required. */
  confirmName: string;
  impact?: Impact;
  /** Extra lines (e.g. installation plan summary). */
  details?: string[];
}

const RISK_LABEL = { read: 'READ-ONLY', change: 'CHANGES SERVER STATE', destructive: 'DESTRUCTIVE — CANNOT BE UNDONE' } as const;

/**
 * The only place Approvals are minted. Always shows: server + environment, target, exact command, risk, impact.
 * Blockers stop the operation. Typed confirmation is required for destructive or shared-impact operations and for
 * changes on production servers.
 */
export class SafetyGate {
  constructor(
    private readonly prompter: () => Prompter,
    private readonly audit: AuditLog,
    private readonly logger: Logger,
  ) {}

  async request(req: ApprovalRequest): Promise<Approval> {
    const { server, op, args, target, impact } = req;
    const command = op.display(args);
    const base: Omit<AuditEntry, 'outcome'> = {
      ts: new Date().toISOString(),
      serverId: server.id,
      server: server.name,
      environment: server.environment,
      op: op.id,
      risk: op.risk,
      command,
      target,
    };

    if (op.risk === 'read') {
      throw new BaronError('Internal', 'Read operations do not need approval.');
    }
    if (impact?.blockers.length) {
      await this.audit.append({ ...base, outcome: 'blocked', detail: impact.blockers.join(' ') });
      throw new BaronError('Validation', `${op.title} refused: ${impact.blockers.join(' ')}`);
    }

    const production = server.environment === 'production';
    const typed =
      op.risk === 'destructive' || impact?.requireTypedConfirmation === true || impact?.level === 'shared' || (production && op.risk === 'change');

    const lines = [
      `Server: ${server.name} (${server.environment}) — ${server.username}@${server.host}:${server.port}`,
      `Target: ${target}`,
      `Command: ${command}${op.sudo ? '   [runs as root]' : ''}`,
      `Risk: ${RISK_LABEL[op.risk]}${impact ? ` · impact: ${impact.level.toUpperCase()}` : ''}`,
      ...(impact?.effects.length ? ['', 'Expected effect:', ...impact.effects.map((e) => `• ${e}`)] : []),
      ...(impact?.affectedGroups.length ? ['', `Other sites/projects affected: ${impact.affectedGroups.join(', ')}`] : []),
      ...(req.details?.length ? ['', ...req.details] : []),
      ...(production ? ['', 'This is a PRODUCTION server.'] : []),
    ];

    const ok = await this.prompter().confirm(`${op.title}?`, lines.join('\n'), op.risk === 'destructive' ? 'Delete' : 'Proceed');
    if (!ok) {
      await this.audit.append({ ...base, outcome: 'declined' });
      throw new BaronError('Cancelled', 'Declined.');
    }
    if (typed) {
      const v = await this.prompter().input({
        title: `Confirm: ${op.title}`,
        prompt: `Type "${req.confirmName}" to confirm (${op.risk === 'destructive' ? 'destructive' : production ? 'production server' : 'shared impact'}).`,
        validate: (x) => (x === req.confirmName ? undefined : 'Does not match.'),
      });
      if (v !== req.confirmName) {
        await this.audit.append({ ...base, outcome: 'declined', detail: 'typed confirmation not given' });
        throw new BaronError('Cancelled', 'Declined.');
      }
    }
    await this.audit.append({ ...base, outcome: 'approved' });
    this.logger.info(`approved ${op.id} on "${server.name}": ${command}`);
    return Approval.mint(op, server.id, args);
  }

  async record(req: Pick<ApprovalRequest, 'server' | 'op' | 'args' | 'target'>, outcome: 'succeeded' | 'failed', detail?: string): Promise<void> {
    await this.audit.append({
      ts: new Date().toISOString(),
      serverId: req.server.id,
      server: req.server.name,
      environment: req.server.environment,
      op: req.op.id,
      risk: req.op.risk,
      command: req.op.display(req.args),
      target: req.target,
      outcome,
      ...(detail ? { detail: detail.slice(0, 2000) } : {}),
    });
  }

  /**
   * Phase 9: ONE confirmation for a multi-step job (restore drill, restore from the backup server, bulk update). The plan
   * lists every step; the returned PlanApproval can mint an approval only for a declared step (operation + server, and the
   * exact arguments when they are known up front), each step once. Typed confirmation when any step is destructive, on a
   * production server, or when `typed` is set.
   */
  async requestPlan(plan: { title: string; summary: string[]; steps: PlanStep[]; confirmName: string; typed?: boolean; ttlMs?: number }): Promise<PlanApproval> {
    const readStep = plan.steps.find((x) => x.op.risk === 'read');
    if (readStep || !plan.steps.length) {
      throw new BaronError('Internal', readStep ? `${readStep.op.id} is read-only and needs no approval` : 'empty plan');
    }
    const typed = !!plan.typed || plan.steps.some((x) => x.op.risk === 'destructive' || x.server.environment === 'production');
    const lines = [
      ...plan.summary,
      '',
      'Steps:',
      ...plan.steps.map((x, i) => `${i + 1}. [${x.server.name}${x.server.environment === 'production' ? ', PRODUCTION' : ''}] ${x.op.title} — ${x.target}${x.op.risk === 'destructive' ? '  (DESTRUCTIVE)' : ''}`),
    ];
    const audit = (x: PlanStep, outcome: AuditEntry['outcome'], detail?: string) =>
      this.audit.append({
        ts: new Date().toISOString(), serverId: x.server.id, server: x.server.name, environment: x.server.environment, op: x.op.id, risk: x.op.risk,
        command: x.args ? x.op.display(x.args) : `${x.op.title} (arguments decided during the plan)`, target: x.target, outcome, detail: `plan "${plan.title}"${detail ? `: ${detail}` : ''}`,
      });
    const ok = await this.prompter().confirm(`${plan.title}?`, lines.join('\n'), typed && plan.steps.some((x) => x.op.risk === 'destructive') ? 'Delete' : 'Proceed');
    if (!ok) {
      await audit(plan.steps[0], 'declined');
      throw new BaronError('Cancelled', 'Declined.');
    }
    if (typed) {
      const v = await this.prompter().input({
        title: `Confirm: ${plan.title}`,
        prompt: `Type "${plan.confirmName}" to confirm.`,
        validate: (x) => (x === plan.confirmName ? undefined : 'Does not match.'),
      });
      if (v !== plan.confirmName) {
        await audit(plan.steps[0], 'declined', 'typed confirmation not given');
        throw new BaronError('Cancelled', 'Declined.');
      }
    }
    for (const x of plan.steps) {
      await audit(x, 'approved');
    }
    this.logger.info(`approved plan "${plan.title}" (${plan.steps.length} steps)`);
    return new PlanApproval(plan.title, plan.steps, Date.now() + (plan.ttlMs ?? 12 * 3600_000));
  }
}

export interface PlanStep {
  server: ServerRecord;
  op: OpSpec;
  /** exact arguments when known before the plan starts; otherwise the step accepts the arguments the plan decides */
  args?: readonly string[];
  target: string;
}

/** The approval of one plan: mints single-use approvals for its declared steps only, until it expires. */
export class PlanApproval {
  private readonly used = new Set<number>();

  constructor(
    readonly title: string,
    private readonly steps: readonly PlanStep[],
    private readonly expires: number,
  ) {}

  approve(op: OpSpec, serverId: string, args: readonly string[]): Approval {
    if (Date.now() > this.expires) {
      throw new BaronError('Validation', `The approval of "${this.title}" expired. Please start it again.`);
    }
    const i = this.steps.findIndex(
      (x, n) => !this.used.has(n) && x.op.id === op.id && x.server.id === serverId && (!x.args || (x.args.length === args.length && x.args.every((v, k) => v === args[k]))),
    );
    if (i < 0) {
      throw new BaronError('Validation', `"${op.title}" on this server is not a step of the approved plan "${this.title}".`);
    }
    this.used.add(i);
    return Approval.mint(op, serverId, args);
  }
}
