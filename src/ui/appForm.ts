import { required } from '../core/required';
import {
  APP_TEMPLATES,
  AppDefinition,
  AppInput,
  AppKey,
  checkAppName,
  checkVariant,
  DEFAULT_VARIANT,
  checkBranch,
  checkCommit,
  parseGitUrl,
} from '../apps/model';
import type { Prompter } from './prompter';

/**
 * Add / edit an application. The Frappe framework is never entered here (it belongs to a Framework Profile).
 * Access mode follows from the URL and visibility: SSH URLs and private repositories always use a server deploy key.
 */
export async function runAppForm(prompter: Prompter, existing: readonly AppKey[], current?: AppDefinition): Promise<AppInput> {
  const verb = current ? 'Edit Application' : 'Add Application';
  let base: Partial<AppInput> = current ?? {};
  if (!current) {
    const tpl = required(
      await prompter.pick<number>(
        [
          { label: 'Blank', detail: 'Enter the repository of your own application.', value: -1 },
          ...APP_TEMPLATES.map((t, i) => ({ label: t.label, detail: `${t.repoUrl} · ${t.defaultBranch} (editable)`, value: i })),
        ],
        { title: `${verb} (1/8)`, placeHolder: 'Start from' },
      ),
    );
    if (tpl >= 0) {
      const { label: _l, ...t } = APP_TEMPLATES[tpl];
      base = t;
    }
  }
  const others = existing.filter((k) => !(current && k.name === current.name && k.variant === current.variant));

  const name = required(await prompter.input({
    title: `${verb} (2/8)`,
    prompt: 'App (Python package) name — must match the package folder in the repository',
    placeHolder: 'e.g. my_app',
    value: base.name,
    validate: (v) => checkAppName(v),
  })).trim();

  const variant = required(await prompter.input({
    title: `${verb} (3/8)`,
    prompt: `Variant of "${name}" — several variants of the same app can be registered (e.g. Trade, POS)`,
    value: base.variant ?? DEFAULT_VARIANT,
    validate: (v) => checkVariant(v, name, others),
  })).trim();

  const title = required(await prompter.input({ title: `${verb} (4/8)`, prompt: 'Display title (optional)', value: base.title ?? name })).trim();

  const repoUrl = required(await prompter.input({
    title: `${verb} (5/8)`,
    prompt: 'Git repository URL (https:// for public, git@host:org/repo.git for private)',
    value: base.repoUrl,
    validate: (v) => {
      const u = parseGitUrl(v);
      return 'error' in u ? u.error : undefined;
    },
  })).trim();
  const url = parseGitUrl(repoUrl);
  const isSsh = !('error' in url) && url.transport === 'ssh';

  const visibility = isSsh
    ? required(await prompter.pick<'public' | 'private'>(
        [
          { label: 'Private', detail: 'Accessed with a read-only deploy key generated on each server.', value: 'private' },
          { label: 'Public (over SSH)', detail: 'Still needs a deploy key because Git hosts require SSH authentication.', value: 'public' },
        ],
        { title: `${verb} (6/8)`, activeValue: base.visibility ?? 'private' },
      ))
    : required(await prompter.pick<'public' | 'private'>(
        [
          { label: 'Public', detail: 'Cloned anonymously over https.', value: 'public' },
          { label: 'Private', detail: 'Not possible over https without tokens — switch to the SSH URL instead.', value: 'private' },
        ],
        { title: `${verb} (6/8)`, activeValue: base.visibility ?? 'public' },
      ));

  const defaultBranch = required(await prompter.input({
    title: `${verb} (7/8)`,
    prompt: 'Branch',
    value: base.defaultBranch ?? 'main',
    validate: checkBranch,
  })).trim();

  const pinnedCommit = required(await prompter.input({
    title: `${verb} (8/8)`,
    prompt: 'Pinned commit (optional, full 40-character SHA). Profiles always record the exact commit they use.',
    value: base.pinnedCommit ?? '',
    validate: checkCommit,
  })).trim();

  return {
    name,
    variant,
    title: title || name,
    repoUrl,
    defaultBranch,
    ...(pinnedCommit ? { pinnedCommit } : {}),
    visibility,
    auth: isSsh || visibility === 'private' ? 'deployKey' : 'none',
    ...(base.notes ? { notes: base.notes } : {}),
  };
}
