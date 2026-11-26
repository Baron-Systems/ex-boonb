import { BaronError, isCancelled, userMessage } from '../errors';
import { Logger } from '../logger';

/** How the registry surfaces failures. Implemented with vscode.window in production, faked in tests. */
export interface Notifier {
  error(message: string, ...actions: string[]): Thenable<string | undefined>;
}

export interface CommandSpec {
  id: string;
  handler: (...args: unknown[]) => unknown;
}

/** Function that actually registers with VS Code (vscode.commands.registerCommand). */
export type RegisterFn = (id: string, cb: (...args: unknown[]) => unknown) => { dispose(): unknown };

export const SHOW_LOGS_ACTION = 'Show Logs';

/**
 * Wraps every command handler with uniform logging and error handling:
 *  - start/finish/duration logged at debug level
 *  - BaronError → its user message; anything else → generic message + full detail in the log
 *  - cancellations are silent
 * Handlers never throw into VS Code.
 */
export class CommandRegistry {
  private readonly ids: string[] = [];

  constructor(
    private readonly register: RegisterFn,
    private readonly logger: Logger,
    private readonly notifier: Notifier,
    private readonly onShowLogs: () => void,
  ) {}

  get registeredIds(): readonly string[] {
    return this.ids;
  }

  /** The last command failures (redacted), newest last — shown to the user as notifications; kept for tests. */
  readonly recentErrors: string[] = [];

  add(spec: CommandSpec): { dispose(): unknown } {
    if (this.ids.includes(spec.id)) {
      throw new BaronError('Internal', `Command ${spec.id} registered twice.`);
    }
    this.ids.push(spec.id);
    return this.register(spec.id, (...args: unknown[]) => this.run(spec, args));
  }

  async run(spec: CommandSpec, args: unknown[]): Promise<unknown> {
    const started = Date.now();
    this.logger.debug(`command ${spec.id} started`);
    try {
      const result = await spec.handler(...args);
      this.logger.debug(`command ${spec.id} finished in ${Date.now() - started}ms`);
      return result;
    } catch (err) {
      if (isCancelled(err)) {
        this.logger.info(`command ${spec.id} cancelled`);
        return undefined;
      }
      const msg = userMessage(err);
      this.recentErrors.push(`${spec.id}: ${this.logger.redactor.redact(msg)}`);
      this.recentErrors.splice(0, Math.max(0, this.recentErrors.length - 50));
      const level = err instanceof BaronError && err.kind === 'Validation' ? 'warn' : 'error';
      this.logger[level](`command ${spec.id} failed: ${msg}`, err);
      // Do not await: a non-modal notification only resolves when dismissed, which would hang the command.
      void Promise.resolve(this.notifier.error(this.logger.redactor.redact(msg), SHOW_LOGS_ACTION)).then(
        (choice) => {
          if (choice === SHOW_LOGS_ACTION) {
            this.onShowLogs();
          }
        },
        () => undefined,
      );
      return undefined;
    }
  }
}
