"""(0.15.1, his decision 2026-12-01) JavaScript and TypeScript files that can't run in
Home Assistant: the developer's own scripts and sources shipped beside the real code.

Read only, never run: a text read of each file, through js_wrapper's token pass (regex
literals and nested templates read right; comments and strings aren't code).

Found on a real integration whose release ships `frontend-src/`: Playwright scripts that
drive a test browser, and the TypeScript the served bundles are built from. Its 13
"reads the login token" and ~50 "runs code built at run time" findings were all there.
A file counts as never running when a browser can't run any of it, whichever way it is
loaded:

1. It imports a package by name in a static import (`import { chromium } from
   "playwright"`, `import fs from "node:fs"`, `export … from "pkg"`). Loaded as a module,
   the browser can't resolve the name without an import map, so the module fails before
   any of its code runs; loaded as a classic script, `import` is a syntax error.
2. It is TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`) and uses syntax only TypeScript has
   (`interface X {`, `type X =`, `import type`, a typed parameter `(url: string)`, a
   return type `): Promise<…> {`): in a browser the whole file is a syntax error. What
   runs is the compiled JavaScript, scanned and scored on its own. (A `.ts` file without
   such syntax is plain JavaScript and isn't set aside.)
3. It imports (statically, by a relative path) a file of the app that is 1 or 2: the
   module graph fails to link, so it doesn't run either.

Nothing is set aside when the rest of the app (any file not set aside, Python included)
mentions an import map (`importmap`: one can make a package name resolve), or when its
Python starts Node or a relative of it (`node`, `npx`, `deno`, `bun`, `tsx`, `ts-node`),
which could run such a script outside the browser.

Findings in these files get models.Tag.TEST_CODE (scanner._label_test_code): kept in the
stored report, listed apart, not counted toward Threat or Exposure.
"""

from __future__ import annotations

import re
from pathlib import Path

from sniff_test.analyzers.js_wrapper import _js_parsed

_JS = (".js", ".mjs", ".cjs", ".jsx")
_TS = (".ts", ".tsx", ".mts", ".cts")
_DECLARATIONS = (".d.ts", ".d.mts", ".d.cts")
_MAX_FILES = 5000
_MAX_BYTES = 20_000_000
# A specifier a browser can fetch: a path, or a URL it knows how to load
_FETCHABLE = re.compile(r"^(?:\.{0,2}/|https?:|data:|blob:)")
_RUNNERS = re.compile(
    r"""["'](?:node|nodejs|npx|deno|bun|bunx|tsx|ts-node)(?:\.exe)?["']"""
    r"""|["'][^"'\n]{0,200}/(?:node|nodejs|npx|deno|bun|bunx|tsx|ts-node)["']"""
)
_SUBPROCESS = re.compile(
    r"\bsubprocess\b|create_subprocess_(?:exec|shell)|\bos\.(?:system|popen|exec)"
)
_STATEMENT_START = frozenset({";", "{", "}"})


def never_run(root: Path) -> frozenset[str]:
    """Files under `root` (paths relative to it, as findings name them) that can't run in
    Home Assistant; empty when a safety net applies."""
    root = root.resolve()
    files = _code_files(root)
    if not files:
        return frozenset()
    texts = {rel: _text(root / rel) for rel in files}
    imports = {rel: _static_imports(texts[rel]) for rel in files}
    out = {
        rel
        for rel in files
        if any(spec and not _FETCHABLE.match(spec) for spec in imports[rel])
        or (rel.endswith(_TS) and _typescript_only(texts[rel]))
    }
    if not out:
        return frozenset()
    # 3. what links to one of them fails with it (to a fixed point)
    changed = True
    while changed:
        changed = False
        for rel in files:
            if rel in out:
                continue
            for spec in imports[rel]:
                target = _relative(root, rel, spec)
                if target is not None and target in out:
                    out.add(rel)
                    changed = True
                    break
    if _safety_net(root, texts, out):
        return frozenset()
    return frozenset(out)


def _code_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*")):
        name = p.name
        if not (name.endswith(_JS) or name.endswith(_TS)) or name.endswith(_DECLARATIONS):
            continue
        if not p.is_file() or p.is_symlink():
            continue
        out.append(p.relative_to(root).as_posix())
        if len(out) >= _MAX_FILES:
            break
    return out


def _text(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_BYTES:
            return ""
        return path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def _static_imports(text: str) -> list[str]:
    """The specifiers of the file's static `import … from "x"`, `import "x"` and
    `export … from "x"`, read from code tokens (a dynamic `import(…)`, `x.import` and
    anything in a comment or string don't count)."""
    if "import" not in text and "export" not in text:
        return []
    toks, _pairs = _js_parsed(text)
    out: list[str] = []
    n = len(toks)
    for i, (kind, value, _o) in enumerate(toks):
        if kind != "id" or value not in ("import", "export"):
            continue
        prev = toks[i - 1][1] if i else ";"
        if prev not in _STATEMENT_START:
            continue  # `x.import`, `a = import…`
        if i + 1 >= n or toks[i + 1][1] in ("(", "."):
            continue  # `import(…)`, `import.meta`
        if value == "import" and toks[i + 1][0] == "str":
            out.append(_unquote(toks[i + 1][1]))  # import "x"
            continue
        # up to the statement's end: `from` then a string
        depth = 0
        for j in range(i + 1, min(n, i + 400)):
            k, v, _ = toks[j]
            if v in ("{", "("):
                depth += 1
            elif v in ("}", ")"):
                depth -= 1
            elif depth == 0 and v == ";":
                break
            elif depth == 0 and k == "id" and v == "from":
                if j + 1 < n and toks[j + 1][0] == "str":
                    out.append(_unquote(toks[j + 1][1]))
                break
            elif (
                depth == 0
                and value == "export"
                and k == "id"
                and v
                in (
                    "function",
                    "class",
                    "const",
                    "let",
                    "var",
                    "default",
                    "async",
                )
            ):
                break  # an export of its own code, not a re-export
    return [s for s in out if s is not None]


def _unquote(tok: str) -> str | None:
    if len(tok) >= 2 and tok[0] in "\"'" and tok[-1] == tok[0]:
        return tok[1:-1]
    return None  # a template literal: not a static specifier


def _relative(root: Path, rel: str, spec: str) -> str | None:
    """The app file a relative specifier names (with `.js`, `.mjs`, `.ts` … or
    `/index.js` tried), or None."""
    if not spec.startswith(("./", "../")):
        return None
    base = (root / rel).parent / spec.split("?", 1)[0].split("#", 1)[0]
    for cand in (base, *(base.with_name(base.name + s) for s in (*_JS, *_TS)), base / "index.js"):
        try:
            r = cand.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            return None
        if cand.is_file():
            return r
    return None


def _typescript_only(text: str) -> bool:
    """Syntax only TypeScript has, read from code tokens. Each form below is a syntax
    error in JavaScript however the file is loaded; anything that could be JavaScript
    (`type\nX = 1` is two statements, `c ? (a) : b => d` an arrow) doesn't count:
    - `interface X {` / `interface X<` / `interface X extends`, or `type X =` / `type X<`,
      at a statement's start, on one line;
    - `import type {…}`, `import type * as`, `import type X from`, `export type {…}`;
    - a typed parameter: `(name: …` or `(name?: …`;
    - a return type: `): T {` where T is only names, `.`, `<>`, `[]`, `|`, `&`, `,` or
      literals."""
    toks, _pairs = _js_parsed(text)
    n = len(toks)
    for i in range(n - 2):
        k, v, o = toks[i]
        prev = toks[i - 1][1] if i else ";"
        nxt, nxt2 = toks[i + 1], toks[i + 2]
        if (
            k == "id"
            and v in ("interface", "type")
            and (prev in _STATEMENT_START or prev == "export")
            and nxt[0] == "id"
            and "\n" not in text[o : nxt[2]]
            and nxt2[1] in (("{", "<", "extends") if v == "interface" else ("=", "<"))
        ):
            return True
        if (
            k == "id"
            and v in ("import", "export")
            and nxt[1] == "type"
            and (nxt2[1] in ("{", "*") or (v == "import" and nxt2[0] == "id" and nxt2[1] != "from"))
        ):
            return True
        if (
            v == "("
            and nxt[0] == "id"
            and (nxt2[1] == ":" or (nxt2[1] == "?" and i + 3 < n and toks[i + 3][1] == ":"))
        ):
            return True
        if v == ")" and nxt[1] == ":" and nxt2[0] == "id" and _return_type(toks, i + 2):
            return True
    return False


_TYPE_PUNCT = frozenset({".", "<", ">", "[", "]", "|", "&", ","})


def _return_type(toks: list[tuple[str, str, int]], start: int) -> bool:
    """From `start` (after `):`), only type tokens up to a `{`."""
    for j in range(start, min(len(toks), start + 60)):
        k, v, _o = toks[j]
        if v == "{":
            return j > start
        if k in ("id", "str", "num") or v in _TYPE_PUNCT:
            continue
        return False
    return False


def _safety_net(root: Path, texts: dict[str, str], out: set[str]) -> bool:
    """An import map mentioned anywhere else in the app, or Python that starts Node or a
    relative of it."""
    for rel, text in texts.items():
        if rel not in out and "importmap" in text.lower():
            return True
    for p in sorted(root.rglob("*"))[:20000]:
        if (
            p.suffix.lower() not in (".py", ".html", ".htm", ".json")
            or not p.is_file()
            or p.is_symlink()
        ):
            continue
        text = _text(p)
        if "importmap" in text.lower():
            return True
        if p.suffix == ".py" and _SUBPROCESS.search(text) and _RUNNERS.search(text):
            return True
    return False
