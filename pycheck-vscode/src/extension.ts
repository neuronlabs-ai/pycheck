import * as vscode from 'vscode';
import * as cp from 'child_process';
import * as path from 'path';

let diagnosticCollection: vscode.DiagnosticCollection;
const analysisGeneration = new Map<string, number>();
const activeAnalyses = new Map<string, cp.ChildProcess>();

interface PyCheckDiagnostic {
    line: number;
    col: number;
    severity: string;
    code: string;
    message: string;
    help?: string;
}

export function activate(context: vscode.ExtensionContext) {
    diagnosticCollection = vscode.languages.createDiagnosticCollection('pycheck');
    context.subscriptions.push(diagnosticCollection);

    // Run on file save
    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument((doc) => {
            if (doc.languageId === 'python') {
                analyzeDocument(doc);
            }
        })
    );

    // Run on file open
    context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument((doc) => {
            if (doc.languageId === 'python') {
                analyzeDocument(doc);
            }
        })
    );

    context.subscriptions.push(
        vscode.workspace.onDidCloseTextDocument((doc) => {
            activeAnalyses.get(doc.uri.toString())?.kill();
            activeAnalyses.delete(doc.uri.toString());
            diagnosticCollection.delete(doc.uri);
            analysisGeneration.delete(doc.uri.toString());
        })
    );

    // Run on active editor change
    context.subscriptions.push(
        vscode.window.onDidChangeActiveTextEditor((editor) => {
            if (editor && editor.document.languageId === 'python') {
                analyzeDocument(editor.document);
            }
        })
    );

    // Analyze any already-open Python files
    vscode.workspace.textDocuments.forEach((doc) => {
        if (doc.languageId === 'python') {
            analyzeDocument(doc);
        }
    });

    // Register command to manually run analysis
    context.subscriptions.push(
        vscode.commands.registerCommand('pycheck.analyze', () => {
            const editor = vscode.window.activeTextEditor;
            if (editor && editor.document.languageId === 'python') {
                analyzeDocument(editor.document);
            }
        })
    );

    // Status bar
    const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBar.text = '$(shield) PyCheck';
    statusBar.tooltip = 'PyCheck — Python ML safety static analysis';
    statusBar.command = 'pycheck.analyze';
    statusBar.show();
    context.subscriptions.push(statusBar);
}

function analyzeDocument(document: vscode.TextDocument) {
    const documentKey = document.uri.toString();
    const generation = (analysisGeneration.get(documentKey) || 0) + 1;
    analysisGeneration.set(documentKey, generation);
    const documentVersion = document.version;
    activeAnalyses.get(documentKey)?.kill();
    activeAnalyses.delete(documentKey);

    const config = vscode.workspace.getConfiguration('pycheck');
    const enabled = config.get<boolean>('enabled', true);
    if (!enabled) {
        diagnosticCollection.delete(document.uri);
        return;
    }

    const pythonPath = config.get<string>('pythonPath', 'python');
    const showInfo = config.get<boolean>('showInfo', false);
    const ignoreRules = config.get<string>('ignore', '').trim();
    const selectRules = config.get<string>('select', '').trim();
    const filePath = document.uri.fsPath;

    const args = ['-m', 'pycheck', filePath, '--json'];
    if (showInfo) {
        args.push('--info');
    }
    if (ignoreRules) {
        args.push('--ignore', ignoreRules);
    }
    if (selectRules) {
        args.push('--select', selectRules);
    }

    const options: cp.ExecFileOptions = {
        timeout: 10000,
        maxBuffer: 1024 * 1024,
    };

    let child: cp.ChildProcess;
    child = cp.execFile(pythonPath, args, options, (error, stdout, stderr) => {
        if (activeAnalyses.get(documentKey) === child) {
            activeAnalyses.delete(documentKey);
        }
        // Ignore an older subprocess if a newer save/open/focus event has started.
        if (analysisGeneration.get(documentKey) !== generation || document.isClosed) {
            return;
        }
        // The on-disk scan may have started before a newer unsaved edit.
        if (document.version !== documentVersion) {
            return;
        }

        const diagnostics: vscode.Diagnostic[] = [];
        const output = String(stdout);
        let parsedSuccessfully = false;

        if (output.trim()) {
            try {
                const parsed = JSON.parse(output.trim());
                parsedSuccessfully = true;
                let results: PyCheckDiagnostic[] = [];
                if (Array.isArray(parsed)) {
                    results = parsed;
                } else if (typeof parsed === 'object' && parsed !== null) {
                    const dict = parsed as Record<string, PyCheckDiagnostic[]>;
                    const canonicalPath = (value: string) => {
                        const resolved = path.normalize(path.resolve(value));
                        return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
                    };
                    const matchingKey = Object.keys(dict).find((key) => canonicalPath(key) === canonicalPath(filePath));
                    if (matchingKey && Array.isArray(dict[matchingKey])) {
                        results = dict[matchingKey];
                    }
                }

                for (const result of results) {
                    const requestedLine = Number.isFinite(result.line) ? Math.floor(result.line) - 1 : 0;
                    const line = Math.min(Math.max(0, requestedLine), Math.max(0, document.lineCount - 1));
                    if (document.lineCount === 0) continue;
                    const docLine = document.lineAt(line);
                    const lineEnd = docLine.range.end.character;
                    const requestedCol = Number.isFinite(result.col) ? Math.floor(result.col) : 0;
                    const codePoints = Array.from(docLine.text).slice(0, Math.max(0, requestedCol));
                    const utf16Col = codePoints.reduce(
                        (column, character) => column + (character.codePointAt(0)! > 0xffff ? 2 : 1),
                        0
                    );
                    const col = Math.min(utf16Col, lineEnd);
                    const endCol = Math.min(lineEnd, Math.max(col + 1, lineEnd));
                    const range = new vscode.Range(
                        new vscode.Position(line, col),
                        new vscode.Position(line, endCol)
                    );

                    let severity: vscode.DiagnosticSeverity;
                    switch (result.severity) {
                        case 'error':
                            severity = vscode.DiagnosticSeverity.Error;
                            break;
                        case 'warning':
                            severity = vscode.DiagnosticSeverity.Warning;
                            break;
                        default:
                            severity = vscode.DiagnosticSeverity.Information;
                            break;
                    }

                    const message = result.help
                        ? `${result.message}\n\nHelp: ${result.help}`
                        : result.message;

                    const diagnostic = new vscode.Diagnostic(range, message, severity);
                    diagnostic.code = result.code;
                    diagnostic.source = 'PyCheck';
                    diagnostics.push(diagnostic);
                }
            } catch (e) {
                parsedSuccessfully = false;
            }
        }

        if (!parsedSuccessfully) {
            const reason = error
                ? `${error.message}${stderr ? `\n${String(stderr).trim()}` : ''}`
                : 'PyCheck returned no valid JSON diagnostics.';
            const diagnostic = new vscode.Diagnostic(
                new vscode.Range(new vscode.Position(0, 0), new vscode.Position(0, 0)),
                `PyCheck could not analyze this file: ${reason}`,
                vscode.DiagnosticSeverity.Error
            );
            diagnostic.code = 'PYCHECK_ENGINE';
            diagnostic.source = 'PyCheck';
            diagnostics.push(diagnostic);
        }

        diagnosticCollection.set(document.uri, diagnostics);
    });
    activeAnalyses.set(documentKey, child);
}

export function deactivate() {
    diagnosticCollection?.dispose();
}
