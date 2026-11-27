/**
 * Phase 10: New App — the files `bench new-app` creates for Frappe 16, generated here (no bench needed). The repository
 * root is the app folder: pyproject.toml (flit) + the package <name>/ with hooks.py, modules.txt, patches.txt, one module.
 */
export interface NewAppSpec {
  name: string;
  title: string;
  description: string;
  publisher: string;
  email: string;
  license: 'MIT' | 'GPL-3.0' | 'AGPL-3.0' | 'Proprietary';
}

export const NEW_APP_NAME_RE = /^[a-z][a-z0-9_]{1,62}$/;
const RESERVED = new Set(['frappe', 'erpnext', 'bench', 'baron', 'hrms', 'test', 'tests', 'app', 'apps', 'sites']);

export function checkNewAppName(v: string): string | undefined {
  if (!NEW_APP_NAME_RE.test(v)) {
    return 'Lowercase letters, digits and "_", starting with a letter (it becomes the Python package), e.g. baron_crm.';
  }
  if (RESERVED.has(v)) {
    return `"${v}" is reserved.`;
  }
  return undefined;
}

/** Module folder name Frappe derives from a title ("Baron CRM" → "baron_crm"). */
export function scrub(title: string): string {
  return title.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'core';
}

const py = (s: string) => JSON.stringify(s);

export function scaffold(s: NewAppSpec): Record<string, string> {
  const n = s.name;
  const mod = scrub(s.title);
  const year = new Date().getUTCFullYear();
  const license = s.license === 'MIT'
    ? `MIT License\n\nCopyright (c) ${year} ${s.publisher}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:\n\nThe above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.\n\nTHE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.\n`
    : s.license === 'Proprietary' ? `Copyright (c) ${year} ${s.publisher}. All rights reserved.\n` : `${s.license}\n\nCopyright (c) ${year} ${s.publisher}\n`;
  return {
    'pyproject.toml': [
      '[project]',
      `name = ${py(n)}`,
      `authors = [{ name = ${py(s.publisher)}, email = ${py(s.email)} }]`,
      `description = ${py(s.description)}`,
      'requires-python = ">=3.10"',
      'readme = "README.md"',
      'dynamic = ["version"]',
      'dependencies = []',
      '',
      '[build-system]',
      'requires = ["flit_core >=3.4,<4"]',
      'build-backend = "flit_core.buildapi"',
      '',
      '[tool.bench.frappe-dependencies]',
      'frappe = ">=16.0.0-dev,<17.0.0"',
      '',
      '[tool.ruff]',
      'line-length = 110',
      '',
    ].join('\n'),
    'README.md': `## ${s.title}\n\n${s.description}\n\n#### License\n\n${s.license}\n`,
    'license.txt': license,
    '.gitignore': ['.DS_Store', '*.pyc', '*.egg-info', '*.swp', 'tags', 'node_modules', '__pycache__', 'dist/', ''].join('\n'),
    [`${n}/__init__.py`]: '__version__ = "0.0.1"\n',
    [`${n}/hooks.py`]: [
      `app_name = ${py(n)}`,
      `app_title = ${py(s.title)}`,
      `app_publisher = ${py(s.publisher)}`,
      `app_description = ${py(s.description)}`,
      `app_email = ${py(s.email)}`,
      `app_license = ${py(s.license.toLowerCase())}`,
      '',
      '# Includes in <head>',
      '# app_include_css = "/assets/' + n + '/css/' + n + '.css"',
      '# app_include_js = "/assets/' + n + '/js/' + n + '.js"',
      '',
      '# Document events',
      '# doc_events = {',
      '# \t"*": {',
      '# \t\t"on_update": "method",',
      '# \t}',
      '# }',
      '',
      '# Scheduled tasks',
      '# scheduler_events = {',
      '# \t"daily": ["' + n + '.tasks.daily"],',
      '# }',
      '',
    ].join('\n'),
    [`${n}/modules.txt`]: `${s.title}\n`,
    [`${n}/patches.txt`]: '[pre_model_sync]\n# Patches added in this section will be executed before doctypes are migrated\n# Read docs to understand patches: https://frappeframework.com/docs/v16/user/en/database-migrations\n\n[post_model_sync]\n# Patches added in this section will be executed after doctypes are migrated\n',
    [`${n}/${mod}/__init__.py`]: '',
    [`${n}/config/__init__.py`]: '',
    [`${n}/public/.gitkeep`]: '',
    [`${n}/templates/__init__.py`]: '',
    [`${n}/templates/pages/__init__.py`]: '',
    [`${n}/www/.gitkeep`]: '',
  };
}
