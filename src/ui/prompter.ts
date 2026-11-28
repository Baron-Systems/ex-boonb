import * as vscode from 'vscode';
import { CancelToken } from '../transport/ssh/process';

export interface InputOptions {
  title: string;
  prompt: string;
  value?: string;
  placeHolder?: string;
  password?: boolean;
  validate?: (value: string) => string | undefined;
}

export interface PickItem<T> {
  label: string;
  description?: string;
  detail?: string;
  value: T;
  /** pickMany: selected at the start */
  picked?: boolean;
}

/**
 * All user interaction goes through this interface so commands can be driven by tests
 * (integration tests swap in a scripted prompter via the extension API).
 */
export interface Prompter {
  input(opts: InputOptions): Promise<string | undefined>;
  pick<T>(items: PickItem<T>[], opts: { title: string; placeHolder?: string; activeValue?: T }): Promise<T | undefined>;
  pickMany<T>(items: PickItem<T>[], opts: { title: string; placeHolder?: string }): Promise<T[] | undefined>;
  /** Modal confirmation. Resolves true only when the user clicks `confirmLabel`. */
  confirm(message: string, detail: string, confirmLabel: string): Promise<boolean>;
  info(message: string): void;
  warn(message: string): void;
  /** Run a task with a cancellable progress notification. */
  progress<T>(title: string, task: (token: CancelToken) => Promise<T>): Promise<T>;
}

export class VsCodePrompter implements Prompter {
  async input(opts: InputOptions): Promise<string | undefined> {
    return vscode.window.showInputBox({
      title: opts.title,
      prompt: opts.prompt,
      value: opts.value,
      placeHolder: opts.placeHolder,
      password: opts.password,
      ignoreFocusOut: true,
      validateInput: opts.validate,
    });
  }

  async pick<T>(
    items: PickItem<T>[],
    opts: { title: string; placeHolder?: string; activeValue?: T },
  ): Promise<T | undefined> {
    const qpItems = items.map((i) => ({ label: i.label, description: i.description, detail: i.detail, value: i.value }));
    const qp = vscode.window.createQuickPick<(typeof qpItems)[number]>();
    qp.title = opts.title;
    qp.placeholder = opts.placeHolder;
    qp.ignoreFocusOut = true;
    qp.items = qpItems;
    const active = qpItems.find((i) => i.value === opts.activeValue);
    if (active) {
      qp.activeItems = [active];
    }
    return new Promise<T | undefined>((resolve) => {
      let done = false;
      qp.onDidAccept(() => {
        done = true;
        resolve(qp.selectedItems[0]?.value);
        qp.hide();
      });
      qp.onDidHide(() => {
        if (!done) {
          resolve(undefined);
        }
        qp.dispose();
      });
      qp.show();
    });
  }

  async pickMany<T>(items: PickItem<T>[], opts: { title: string; placeHolder?: string }): Promise<T[] | undefined> {
    const picked = await vscode.window.showQuickPick(
      items.map((i) => ({ label: i.label, description: i.description, detail: i.detail, value: i.value, picked: i.picked })),
      { title: opts.title, placeHolder: opts.placeHolder, canPickMany: true, ignoreFocusOut: true },
    );
    return picked?.map((p) => p.value);
  }

  warn(message: string): void {
    void vscode.window.showWarningMessage(message);
  }

  progress<T>(title: string, task: (token: CancelToken) => Promise<T>): Promise<T> {
    return Promise.resolve(
      vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title, cancellable: true }, (_p, token) => task(token)),
    );
  }

  async confirm(message: string, detail: string, confirmLabel: string): Promise<boolean> {
    const choice = await vscode.window.showWarningMessage(message, { modal: true, detail }, confirmLabel);
    return choice === confirmLabel;
  }

  info(message: string): void {
    void vscode.window.showInformationMessage(message);
  }
}

export { required } from '../core/required';
