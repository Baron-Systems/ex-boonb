import { readdirSync } from 'node:fs';
import * as path from 'node:path';
import Mocha from 'mocha';

/** Entry point loaded by VS Code's extension test host. */
export function run(): Promise<void> {
  const grep = process.env.BARON_TEST_GREP; // run selected tests only (e.g. after a focused fix)
  const mocha = new Mocha({ ui: 'tdd', color: true, timeout: 20000, ...(process.env.BARON_VM_TESTS === '1' ? { timeout: 900000 } : {}), ...(grep ? { grep: new RegExp(grep) } : {}) });
  for (const f of readdirSync(__dirname)) {
    const only = process.env.BARON_TEST_ONLY;
    if (f.endsWith('.test.js') && (!only || f.startsWith(only))) {
      mocha.addFile(path.join(__dirname, f));
    }
  }
  return new Promise((resolve, reject) => {
    mocha.run((failures) => (failures ? reject(new Error(`${failures} integration test(s) failed`)) : resolve()));
  });
}
