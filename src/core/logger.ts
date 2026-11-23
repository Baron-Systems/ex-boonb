import { Redactor } from './redactor';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const ORDER: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

/** Minimal sink interface — satisfied by vscode.OutputChannel and by in-memory fakes in tests. */
export interface LogSink {
  appendLine(line: string): void;
  show?(preserveFocus?: boolean): void;
}

export class Logger {
  private level: LogLevel;

  constructor(
    private readonly sink: LogSink,
    readonly redactor: Redactor,
    level: LogLevel = 'info',
    private readonly now: () => Date = () => new Date(),
  ) {
    this.level = level;
  }

  setLevel(level: LogLevel): void {
    this.level = level;
  }

  debug(msg: string, err?: unknown): void {
    this.write('debug', msg, err);
  }
  info(msg: string, err?: unknown): void {
    this.write('info', msg, err);
  }
  warn(msg: string, err?: unknown): void {
    this.write('warn', msg, err);
  }
  error(msg: string, err?: unknown): void {
    this.write('error', msg, err);
  }

  show(): void {
    this.sink.show?.(true);
  }

  private write(level: LogLevel, msg: string, err?: unknown): void {
    if (ORDER[level] < ORDER[this.level]) {
      return;
    }
    let line = `${this.now().toISOString()} [${level.toUpperCase()}] ${msg}`;
    if (err !== undefined) {
      line += ` | ${describe(err)}`;
    }
    this.sink.appendLine(this.redactor.redact(line));
  }
}

function describe(err: unknown): string {
  if (err instanceof Error) {
    const detail = (err as { detail?: string }).detail;
    const parts = [`${err.name}: ${err.message}`];
    if (detail) {
      parts.push(`detail: ${detail}`);
    }
    if (err.stack) {
      parts.push(err.stack.split('\n').slice(1, 6).join('\n'));
    }
    return parts.join('\n');
  }
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}
