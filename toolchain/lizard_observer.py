"""Reconcile pinned Lizard CSV with independently parsed function ranges."""

import ast
from collections import defaultdict
from contextlib import redirect_stderr, redirect_stdout
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import tokenize


class ObservedSourceError(Exception):
    """A source file cannot be measured with this profile."""


def preflight(data):
    if b"#lizard forgive" in data or b"GENERATED CODE" in data:
        raise ObservedSourceError("lizard_source_directive")


def python_structure(data):
    try:
        text = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        tree = ast.parse(text)
        exclude = {
            (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
            for item in ast.walk(tree)
            if isinstance(item, ast.Expr)
            and isinstance(node := item.value, ast.Constant) and isinstance(node.value, str)
        }
        source = text.split("\n")
        lines = set()
        trivia = {tokenize.INDENT, tokenize.DEDENT, tokenize.NL, tokenize.NEWLINE,
                  tokenize.COMMENT, tokenize.ENDMARKER}
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type in trivia:
                continue
            (start, first), (end, last) = token.start, token.end
            if token.type == tokenize.STRING:
                span = (start, len(source[start - 1][:first].encode()), end,
                        len(source[end - 1][:last].encode()))
                if span in exclude:
                    continue
            lines.update(range(start, end + 1))
        functions = []
        stack = [(tree, 0)]
        while stack:
            node, depth = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append({"start": node.lineno, "head": node.lineno,
                                  "end": node.end_lineno, "depth": depth, "simple": False})
                depth += 1
            stack.extend((child, depth) for child in ast.iter_child_nodes(node))
        return {"functions": functions, "lines": sorted(lines), "declarations": []}
    except UnicodeDecodeError:
        raise ObservedSourceError("invalid_utf8") from None
    except (SyntaxError, ValueError, tokenize.TokenError):
        raise ObservedSourceError("invalid_syntax") from None
    except RecursionError:
        raise ObservedSourceError("parser_limit") from None


def name_id(name):
    # The function name is only needed as a key to compare both outputs.
    return hashlib.sha256(name.encode()).hexdigest()


def cli_signatures(lizard, entry, files):
    by_path = defaultdict(list)
    if not files:
        return by_path
    sys.argv = [entry, "--csv", "--", *files]
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", newline="") as output, \
            tempfile.TemporaryFile(mode="w+", encoding="utf-8") as diagnostics:
        with redirect_stdout(output), redirect_stderr(diagnostics):
            result = lizard.main()
        if result != 0 or diagnostics.tell():
            raise RuntimeError("Lizard CLI failed")
        output.seek(0)
        allowed = set(files)
        for fields in csv.reader(output, strict=True):
            nloc, ccn, _, _, span, _, path, name, _, start, end = fields
            start, end = int(start), int(end)
            if path not in allowed or int(span) != end - start + 1:
                raise RuntimeError("Unexpected CSV source or span")
            by_path[path].append([name_id(name), start, end, int(nloc), int(ccn)])
    return by_path


def observe(lizard, files):
    import lizard_core.file_analyzer as engine

    class Observer(engine.FileInfoBuilder):
        def try_new_function(self, name):
            super().try_new_function(name)
            self.current_function.observed_start = self.current_line

    engine.FileInfoBuilder = Observer
    analyze = lizard.FileAnalyzer(lizard.get_extensions([]))
    for path in files:
        result = analyze(path)
        yield path, result.nloc, [
            {
                "signature": [name_id(f.name), f.start_line, f.end_line, f.nloc, f.cyclomatic_complexity],
                "observed_start": f.observed_start,
            }
            for f in result.function_list
        ]


def emit(value):
    print(json.dumps(value, ensure_ascii=True, separators=(",", ":")))


def reconcile(rows, structure):
    pending = list(structure["functions"])
    measured = []
    for row in rows:
        signature = row["signature"]
        _, first, last, _, _ = signature
        initial = row["observed_start"]
        candidates = [item for item in pending
                      if item["start"] <= first <= item["head"] and item["end"] == last]
        exact = [item for item in candidates if item["start"] == initial]
        if len(exact) == 1:
            candidates = exact
        if len(candidates) != 1:
            if not candidates and any(start <= first <= last <= end
                                      for start, end in structure["declarations"]):
                continue
            raise ObservedSourceError("unverified_function_scope")
        node = candidates[0]
        pending.remove(node)
        measured.append((signature, node))
    for node in pending:
        if not node["simple"]:
            raise ObservedSourceError("unverified_function_scope")
        measured.append(([name_id("straight_line_arrow"), node["start"], node["end"], None, 1], node))

    functions = []
    for signature, node in measured:
        start, end = node["start"], node["end"]
        credited = [line for line in structure["lines"] if start <= line <= end]
        functions.append({"signature": signature, "scope": [start, end],
                          "depth": node["depth"], "credited": credited})
    return functions


def main():
    wheels, metadata, files = sys.argv[1:4], sys.argv[4], sys.argv[5:]
    entry = os.path.join(wheels[0], "lizard.py")
    sys.path[:0] = wheels
    sys.argv = [entry, *files]
    if (not sys.flags.isolated or not sys.flags.no_site or os.getcwd() in sys.path
            or importlib.util.find_spec("lizard").origin != entry):
        raise RuntimeError("Lizard import is outside the approved wheel")
    import lizard
    if os.getcwd() in sys.path or lizard.__file__ != entry:
        raise RuntimeError("Lizard added the analyzed directory to its import path")

    from lizard_languages.javascript import JavaScriptReader
    from lizard_languages.python import PythonReader
    from lizard_languages.typescript import TypeScriptReader

    PythonReader.ext = [*PythonReader.ext, "pyi"]
    JavaScriptReader.ext = [*JavaScriptReader.ext, "jsx"]
    TypeScriptReader.ext = [*TypeScriptReader.ext, "tsx", "mts", "cts"]

    emit(list(sys.version_info[:3]))
    javascript = {}
    if metadata != "-":
        with open(metadata, encoding="utf-8") as stream:
            for row in map(json.loads, stream):
                path = row.pop("path")
                if path in javascript or path not in files:
                    raise RuntimeError("Unexpected syntax proof path")
                javascript[path] = row
    eligible = {}
    for path in files:
        try:
            data = Path(path).read_bytes()
            preflight(data)
            if Path(path).suffix in {".py", ".pyi"}:
                eligible[path] = python_structure(data)
            else:
                structure = javascript.get(path, {"issue": "omitted_input"})
                if "issue" in structure:
                    raise ObservedSourceError(structure["issue"])
                eligible[path] = structure
        except ObservedSourceError as error:
            emit({"path": path, "issue": str(error)})

    signatures = cli_signatures(lizard, entry, eligible)
    for path, _, functions in observe(lizard, eligible):
        csv_rows = signatures.get(path, [])
        if sorted(csv_rows) != sorted(row["signature"] for row in functions):
            emit({"path": path, "issue": "csv_observer_mismatch"})
        else:
            try:
                measured = reconcile(functions, eligible[path])
            except ObservedSourceError as error:
                emit({"path": path, "issue": str(error)})
            else:
                emit({"path": path, "file_nloc": len(eligible[path]["lines"]), "functions": measured})


if __name__ == "__main__":
    main()
