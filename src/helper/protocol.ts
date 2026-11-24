/**
 * baron-helper invocation facts shared by the extension (0.5.2). Access model like VS Code Remote-SSH: whoever can log in
 * as the Baron account over SSH may use the helper's fixed operations; there are no per-computer keys or signed approvals.
 */
export const HELPER_PATH = '/opt/baron/bin/baron-helper';

/** Last JSON line of a helper reply ({"ok":false,"code","message"} on refusal). */
export function helperReply(stdout: string): { ok: boolean; code?: string; message?: string; [k: string]: unknown } | undefined {
  const lines = stdout.trim().split('\n').filter((l) => l.startsWith('{'));
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const o = JSON.parse(lines[i]) as { ok?: unknown };
      if (typeof o.ok === 'boolean') {
        return o as { ok: boolean };
      }
    } catch {
      /* not JSON */
    }
  }
  return undefined;
}

export const HELPER_EXIT: Record<number, string> = {
  64: 'invalid request (refused by baron-helper)',
  65: 'refused by Baron policy',
  69: 'Docker unavailable',
  70: 'helper internal or integrity error',
  75: 'helper busy',
};
