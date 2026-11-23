/**
 * Typed errors used across Baron. UI code maps `kind` to a user-facing message;
 * `detail` goes to the log only (after redaction).
 */
export type BaronErrorKind =
  | 'Validation'
  | 'Storage'
  | 'NotFound'
  | 'Connection'
  | 'HostKey'
  | 'Auth'
  | 'Remote'
  | 'Cancelled'
  | 'Internal';

export class BaronError extends Error {
  constructor(
    public readonly kind: BaronErrorKind,
    message: string,
    public readonly detail?: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'BaronError';
  }
}

export const validationError = (message: string): BaronError => new BaronError('Validation', message);

export function isCancelled(err: unknown): boolean {
  return err instanceof BaronError && err.kind === 'Cancelled';
}

/** Human message for any thrown value. Non-Baron errors get a generic message (details are logged). */
export function userMessage(err: unknown): string {
  if (err instanceof BaronError) {
    switch (err.kind) {
      case 'Validation':
        return err.message;
      case 'Storage':
        return `Storage error: ${err.message}`;
      case 'NotFound':
        return err.message;
      case 'Cancelled':
        return 'Operation cancelled.';
      default:
        return `${err.kind} error: ${err.message}`;
    }
  }
  return 'Unexpected error. See "Baron: Show Logs" for details.';
}
