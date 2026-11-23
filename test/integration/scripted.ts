import type { InputOptions, PickItem, Prompter } from '../../src/ui/prompter';
import type { CancelToken } from '../../src/transport/ssh/process';

/** `{ keep: true }` accepts the value the form pre-filled (e.g. from a template). */
export type Answer = string | boolean | undefined | { keep: true } | { pick: unknown } | { pickMany: 'all' | string[] };

const NEVER: CancelToken = { isCancellationRequested: false, onCancellationRequested: () => ({ dispose: () => undefined }) };

/** Answers prompts from a script. Every scripted input is checked against the form's own validator. */
export class ScriptedPrompter implements Prompter {
  readonly infos: string[] = [];
  readonly warnings: string[] = [];
  readonly asked: string[] = [];
  readonly offered: string[][] = [];
  constructor(private readonly answers: Answer[]) {}

  get remaining(): number {
    return this.answers.length;
  }

  private next(what: string): Answer {
    if (!this.answers.length) {
      throw new Error(`Unexpected prompt: ${what}`);
    }
    this.asked.push(what);
    return this.answers.shift();
  }

  async input(opts: InputOptions): Promise<string | undefined> {
    const a = this.next(`input:${opts.title}`);
    if (a === undefined) {
      return undefined;
    }
    const v = typeof a === 'object' && a !== null && 'keep' in a ? (opts.value ?? '') : String(a);
    const err = opts.validate?.(v);
    if (err) {
      throw new Error(`Scripted value "${v}" failed validation at "${opts.title}": ${err}`);
    }
    return v;
  }

  async pick<T>(items: PickItem<T>[], opts: { title: string }): Promise<T | undefined> {
    this.offered.push(items.map((i) => String(i.value)));
    const a = this.next(`pick:${opts.title}`) as { pick: unknown } | undefined;
    if (a === undefined) {
      return undefined;
    }
    const found = items.find((i) => i.value === a.pick);
    if (!found) {
      throw new Error(`Scripted pick ${String(a.pick)} not offered at "${opts.title}" (offered: ${items.map((i) => String(i.value)).join(', ')})`);
    }
    return found.value;
  }

  async pickMany<T>(items: PickItem<T>[], opts: { title: string }): Promise<T[] | undefined> {
    this.offered.push(items.map((i) => i.label));
    const a = this.next(`pickMany:${opts.title}`) as { pickMany: 'all' | string[] } | undefined;
    if (a === undefined) {
      return undefined;
    }
    return a.pickMany === 'all' ? items.map((i) => i.value) : items.filter((i) => (a.pickMany as string[]).includes(i.label)).map((i) => i.value);
  }

  async confirm(): Promise<boolean> {
    return this.next('confirm') as boolean;
  }

  info(message: string): void {
    this.infos.push(message);
  }

  warn(message: string): void {
    this.warnings.push(message);
  }

  progress<T>(_title: string, task: (token: CancelToken) => Promise<T>): Promise<T> {
    return task(NEVER);
  }
}
