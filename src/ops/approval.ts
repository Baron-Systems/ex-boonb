import { BaronError } from '../core/errors';
import type { OpSpec } from './catalog';

/**
 * Proof that the user approved one specific operation, on one server, with exact arguments.
 * Approvals are minted only by the SafetyGate after the confirmation UI, are single-use, and expire.
 * ConnectionManager refuses every non-read operation without a valid approval.
 */
export class Approval {
  private constructor(
    readonly opId: string,
    readonly serverId: string,
    readonly args: readonly string[],
    readonly issuedAt: number,
  ) {}

  /** @internal — only the SafetyGate module calls this. */
  static mint(op: OpSpec, serverId: string, args: readonly string[]): Approval {
    const a = new Approval(op.id, serverId, [...args], Date.now());
    issued.add(a);
    return a;
  }
}

const issued = new WeakSet<Approval>();
const APPROVAL_TTL_MS = 10 * 60 * 1000;

/** Validate and consume (single use). Throws if invalid. */
export function consumeApproval(a: Approval | undefined, op: OpSpec, serverId: string, args: readonly string[]): void {
  if (!a || !issued.has(a)) {
    throw new BaronError('Validation', `"${op.title}" changes the server and needs your explicit approval.`);
  }
  issued.delete(a);
  if (a.opId !== op.id || a.serverId !== serverId || a.args.length !== args.length || a.args.some((x, i) => x !== args[i])) {
    throw new BaronError('Validation', 'The approval does not match this operation, server or target.');
  }
  if (Date.now() - a.issuedAt > APPROVAL_TTL_MS) {
    throw new BaronError('Validation', 'The approval expired. Please confirm again.');
  }
}
