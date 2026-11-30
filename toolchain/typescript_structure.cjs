// Source-only proof of function ranges and token lines from the pinned parser.
const fs = require("node:fs");
const { TextDecoder } = require("node:util");
const ts = require("/tool/typescript.js");

if (ts.version !== "6.0.3") process.exit(1);

function structure(path, text) {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  if (source.parseDiagnostics.length) return { path, issue: "invalid_syntax" };
  if (source.scriptKind === ts.ScriptKind.JS || source.scriptKind === ts.ScriptKind.JSX) {
    const options = { allowJs: true, noLib: true, noResolve: true, noEmit: true };
    const host = {
      ...ts.createCompilerHost(options),
      getSourceFile: (name) => name === path ? source : undefined,
      fileExists: (name) => name === path,
      readFile: () => undefined,
    };
    if (ts.createProgram([path], options, host).getSyntacticDiagnostics(source).length) {
      return { path, issue: "invalid_syntax" };
    }
  }

  const line = (position) => source.getLineAndCharacterOfPosition(position).line + 1;
  const functions = [];
  const declarations = [];
  const tokens = new Set();
  let stack = [[source, 0]];
  while (stack.length) {
    let [node, depth] = stack.pop();
    const start = line(node.getStart(source));
    const end = line(Math.max(node.getStart(source), node.end - 1));
    if (ts.isFunctionLike(node)) {
      if (node.body) {
        const lastHead = ts.isArrowFunction(node) ? node.equalsGreaterThanToken.end - 1
          : node.body.getStart(source);
        const body = node.body;
        // A single identifier and a property call on it contribute no branches.
        const simple = ts.isArrowFunction(node) && (ts.isIdentifier(body) ||
          (ts.isCallExpression(body) && body.arguments.length === 0 &&
           ts.isPropertyAccessExpression(body.expression) &&
           ts.isIdentifier(body.expression.expression)));
        functions.push({ start, head: line(lastHead), end, depth, simple });
        depth += 1;
      } else {
        declarations.push([start, end]);
      }
    }
    ts.forEachChild(node, (child) => { stack.push([child, depth]); });
  }
  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    const children = node.getChildren(source);
    if (children.length) {
      for (const child of children) pending.push(child);
    } else if (node.end > node.getStart(source) && node.kind !== ts.SyntaxKind.EndOfFileToken) {
      for (let row = line(node.getStart(source)); row <= line(node.end - 1); row += 1) {
        tokens.add(row);
      }
    }
  }
  return { path, functions, declarations, lines: [...tokens].sort((a, b) => a - b) };
}

for (const path of process.argv.slice(2)) {
  let result;
  try {
    result = structure(path, new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(path)));
  } catch (error) {
    if (error instanceof RangeError) result = { path, issue: "parser_limit" };
    else if (error instanceof TypeError && error.code === "ERR_ENCODING_INVALID_ENCODED_DATA") {
      result = { path, issue: "invalid_utf8" };
    } else {
      throw error;
    }
  }
  console.log(JSON.stringify(result));
}
