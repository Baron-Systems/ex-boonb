/** Pure log buffer + filter + render (testable without VS Code). */
export interface LogFilter {
  raw: string;
  test: (line: string) => boolean;
}

/** "/regex/flags" → regex; "!text" → exclude; otherwise case-insensitive substring. */
export function parseFilter(input: string): LogFilter | { error: string } | undefined {
  const raw = input.trim();
  if (!raw) {
    return undefined;
  }
  const m = /^\/(.+)\/([imsu]*)$/.exec(raw);
  if (m) {
    try {
      const re = new RegExp(m[1], m[2].includes('i') ? m[2] : m[2]);
      return { raw, test: (l) => re.test(l) };
    } catch (e) {
      return { error: `Invalid regular expression: ${(e as Error).message}` };
    }
  }
  if (raw.startsWith('!') && raw.length > 1) {
    const t = raw.slice(1).toLowerCase();
    return { raw, test: (l) => !l.toLowerCase().includes(t) };
  }
  const t = raw.toLowerCase();
  return { raw, test: (l) => l.toLowerCase().includes(t) };
}

export class LogBuffer {
  private lines: string[] = [];
  private partial = '';
  dropped = 0;

  constructor(readonly maxLines = 20_000) {}

  /** Append a raw chunk (may contain partial lines). Returns number of complete lines added. */
  push(chunk: string): number {
    const text = this.partial + chunk;
    const parts = text.split('\n');
    this.partial = parts.pop() ?? '';
    this.lines.push(...parts.map((l) => l.replace(/\r$/, '')));
    if (this.lines.length > this.maxLines) {
      const extra = this.lines.length - this.maxLines;
      this.lines.splice(0, extra);
      this.dropped += extra;
    }
    return parts.length;
  }

  /** Flush a trailing partial line (stream ended). */
  end(): void {
    if (this.partial) {
      this.push('\n');
    }
  }

  get size(): number {
    return this.lines.length;
  }

  view(filter?: LogFilter): string[] {
    return filter ? this.lines.filter((l) => filter.test(l)) : [...this.lines];
  }
}

export interface LogHeader {
  title: string;
  state: string;
  command: string;
  filter?: string;
  shown: number;
  total: number;
  dropped: number;
}

export function renderLog(h: LogHeader, lines: string[], redact: (s: string) => string): string {
  const head = [
    `# ${h.title}`,
    `# ${h.state} · ${h.command}`,
    `# ${h.filter ? `filter "${h.filter}": ${h.shown} of ${h.total} lines` : `${h.total} lines`}${h.dropped ? ` (${h.dropped} older lines dropped)` : ''} · secrets are masked`,
    '',
  ];
  return [...head, ...lines.map(redact)].join('\n') + '\n';
}
