// Parsed text only. No project configuration, module resolution or emitted code.
'use strict';
const fs = require('node:fs');
const ts = require(process.argv[2]);

function specifier(value) {
  return value.length <= 240 && /^[.@A-Za-z0-9_/-]+$/.test(value) && !value.startsWith('//')
    ? value : '<unresolved specifier>';
}

function inspect(path, source) {
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true);
  const symbols = [], imports = [], calls = [], interfaces = [], tests = [], flows = [];
  const line = node => file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1;
  function name(node) {
    if (!node) return '';
    if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) return node.text;
    if (node.kind === ts.SyntaxKind.ThisKeyword) return 'this';
    if (ts.isPropertyAccessExpression(node)) {
      const base = name(node.expression);
      return base && base + '.' + node.name.text;
    }
    return '';
  }
  const kinds = new Set([ts.SyntaxKind.IfStatement, ts.SyntaxKind.ForStatement,
    ts.SyntaxKind.ForOfStatement, ts.SyntaxKind.ForInStatement, ts.SyntaxKind.WhileStatement,
    ts.SyntaxKind.DoStatement, ts.SyntaxKind.CatchClause, ts.SyntaxKind.CaseClause,
    ts.SyntaxKind.ConditionalExpression]);
  const diagnostics = file.parseDiagnostics.map(d => ({
    line: file.getLineAndCharacterOfPosition(d.start || 0).line + 1, reason: 'TS' + d.code
  }));
  function walk(node, caller, parameters, enclosing) {
    const at = line(node);
    if (ts.isClassDeclaration(node) || ts.isInterfaceDeclaration(node)) {
      enclosing = name(node.name);
      symbols.push({kind: ts.isClassDeclaration(node) ? 'class' : 'interface', name: enclosing || '<anonymous>', line: at});
    }
    if (ts.isFunctionLike(node) && node.body) {
      const ownName = name(node.name) || (ts.isVariableDeclaration(node.parent) && name(node.parent.name));
      caller = {kind: ts.isMethodDeclaration(node) ? 'method' : 'function',
        name: [enclosing, ownName || '<anonymous>'].filter(Boolean).join('.'), line: at, decisions: 0};
      symbols.push(caller);
      parameters = new Set(node.parameters.map(p => name(p.name)).filter(Boolean));
    }
    if (caller && kinds.has(node.kind)) caller.decisions++;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
        node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
      imports.push({name: specifier(node.moduleSpecifier.text), line: at, kind: ts.isImportDeclaration(node) ? 'import' : 're-export'});
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = name(node.expression);
      const args = node.arguments || [];
      if (callee) {
        calls.push({name: callee, line: at, caller: caller ? caller.name : '<module>'});
        if (callee === 'require' && args.length === 1 && ts.isStringLiteral(args[0]))
          imports.push({name: specifier(args[0].text), line: at, kind: 'require'});
        if (/^(it|test|describe)(\.(only|skip))?$/.test(callee) && args.length > 1 &&
            (ts.isFunctionExpression(args[1]) || ts.isArrowFunction(args[1])))
          tests.push({kind: 'test declaration candidate', name: callee, line: at});
        if (/^(app|router|server)\.(get|put|post|patch|delete|use)$/.test(callee) &&
            args[0] && ts.isStringLiteral(args[0]) && args[0].text.startsWith('/'))
          interfaces.push({kind: 'route registration candidate', name: callee, line: at,
            ...(/^\/[a-zA-Z0-9_/:.{}-]{0,180}$/.test(args[0].text) ? {route: args[0].text} : {})});
        if (['fetch', 'axios.get', 'axios.post', 'http.request', 'https.request'].includes(callee))
          interfaces.push({kind: 'HTTP client call candidate', name: callee, line: at});
        for (const arg of args) if (parameters.has(name(arg)))
          flows.push({from: name(arg), to: callee, caller: caller.name, line: at});
      }
    }
    if (ts.isReturnStatement(node) && parameters.has(name(node.expression)))
      flows.push({from: name(node.expression), to: 'return', caller: caller.name, line: at});
    ts.forEachChild(node, child => walk(child, caller, parameters, enclosing));
  }
  if (!diagnostics.length) walk(file, null, new Set(), '');
  return {symbols, imports, calls, interfaces, tests, flows, diagnostics};
}

const modules = Object.create(null);
for (const [path, source] of Object.entries(JSON.parse(fs.readFileSync(0, 'utf8')))) {
  try { modules[path] = inspect(path, source); }
  catch (error) { modules[path] = {unavailable: error.name}; }
}
process.stdout.write(JSON.stringify({version: ts.version, modules}));
