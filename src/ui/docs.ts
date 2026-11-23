import * as vscode from 'vscode';

export const DOC_SCHEME = 'baron-doc';

/** Read-only virtual documents (plans, audit log). Content is set by Baron and never written to disk. */
export class DocProvider implements vscode.TextDocumentContentProvider, vscode.Disposable {
  private readonly docs = new Map<string, string>();
  private readonly emitter = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.emitter.event;
  private n = 0;

  async show(title: string, content: string, language = 'markdown'): Promise<vscode.TextDocument> {
    const uri = vscode.Uri.from({ scheme: DOC_SCHEME, path: `/${title.replace(/[^A-Za-z0-9 _.-]/g, '_')}.${language === 'markdown' ? 'md' : 'txt'}`, query: String(++this.n) });
    this.docs.set(uri.toString(), content);
    const doc = await vscode.workspace.openTextDocument(uri);
    await vscode.languages.setTextDocumentLanguage(doc, language);
    await vscode.window.showTextDocument(doc, { preview: false });
    return doc;
  }

  provideTextDocumentContent(uri: vscode.Uri): string {
    return this.docs.get(uri.toString()) ?? '';
  }

  dispose(): void {
    this.emitter.dispose();
  }
}
