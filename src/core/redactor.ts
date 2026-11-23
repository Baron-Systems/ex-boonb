/**
 * Removes secrets from any text before it reaches a log, output channel or error message.
 *
 * Two layers:
 *  1. Literal secrets registered at runtime (exact values, e.g. a password the user just typed).
 *  2. Pattern rules for common secret shapes (key=value pairs, PEM blocks, URL credentials, bearer tokens).
 */
export const MASK = '***';

const MIN_LITERAL_LENGTH = 4;

interface Rule {
  re: RegExp;
  replace: string | ((substring: string, ...groups: string[]) => string);
}

const SECRET_KEY = '(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)';

const RULES: Rule[] = [
  // PEM / OpenSSH private key blocks
  {
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    replace: `-----BEGIN PRIVATE KEY-----${MASK}-----END PRIVATE KEY-----`,
  },
  // scheme://user:pass@host
  { re: /([a-z][a-z0-9+.-]*:\/\/[^\s:/@]+):([^\s@/]+)@/gi, replace: `$1:${MASK}@` },
  // Authorization: Bearer xxx / Basic xxx
  { re: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, replace: `$1 ${MASK}` },
  // JSON style: "db_password": "value"
  {
    re: new RegExp(`("[A-Za-z0-9_.-]*${SECRET_KEY}[A-Za-z0-9_.-]*"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*"`, 'gi'),
    replace: `$1"${MASK}"`,
  },
  // CLI flags: --db-password value, --admin-password=value
  {
    re: new RegExp(`(--?[A-Za-z0-9_.-]*${SECRET_KEY}[A-Za-z0-9_.-]*)(=|\\s+)(?!${escapeRe(MASK)})("[^"]*"|'[^']*'|[^\\s,;"']+)`, 'gi'),
    replace: (_m: string, key: string, sep: string) => `${key}${sep}${MASK}`,
  },
  // key=value / key: value (env vars, configs, logs). Plain prose ("no password was provided") is left alone.
  {
    re: new RegExp(`(\\b[A-Za-z0-9_.-]*${SECRET_KEY}[A-Za-z0-9_.-]*)(\\s*[=:]\\s*)(?!${escapeRe(MASK)})("[^"]*"|'[^']*'|[^\\s,;"']+)`, 'gi'),
    replace: (_m: string, key: string, sep: string) => `${key}${sep}${MASK}`,
  },
];

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export class Redactor {
  private readonly literals = new Set<string>();

  /** Register an exact secret value to be masked wherever it appears. Short values are ignored to avoid over-masking. */
  addSecret(value: string | undefined | null): void {
    if (value && value.length >= MIN_LITERAL_LENGTH) {
      this.literals.add(value);
    }
  }

  removeSecret(value: string): void {
    this.literals.delete(value);
  }

  redact(text: string): string {
    let out = text;
    // Longest first so overlapping secrets are fully masked.
    for (const lit of [...this.literals].sort((a, b) => b.length - a.length)) {
      out = out.split(lit).join(MASK);
    }
    for (const rule of RULES) {
      rule.re.lastIndex = 0;
      out = out.replace(rule.re, rule.replace as never);
    }
    return out;
  }
}
