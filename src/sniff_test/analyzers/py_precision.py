"""(0.14.0) Parse-only checks that make three Python rules precise after Semgrep.

Semgrep sees a name's text, not what it holds; these checks read the integration's own
files with `ast` (py_resolve: never run, never imported) and decide:

- `ha-foreign-entry-data` / `-options`: whose config entries a loop reads. The
  integration's own (`async_entries(DOMAIN, include_ignore=False)`, the manifest domain
  as a literal, any constant holding it) is no finding. A foreign entry read only for a
  non-secret field (`entry.data.get(CONF_HOST)`, `entry.data["mac"]`) is no finding.
  (0.15.1) Nor is one whose data or options feed nothing but a yes/no test (`in`,
  `==`, `isinstance`, a truth test, any()/all()) while the loop keeps only the entry's
  title or ID.
  Anything else stays. A `DOMAIN` imported from another package is another
  integration's domain (that used to pass as "own").
- `ha-raw-storage-access`: a path into `.storage` in three levels. Into the app's own
  file or folder (starts with its domain) is `ha-own-storage-path` (info, not
  scored); into `auth*`, `core.config_entries` or `onboarding` through a constant is
  `ha-read-auth-storage` (high); anything else, or anything we can't resolve, stays
  medium.
- `py-runtime-pip`: an install whose packages are all fixed in the code (a literal list
  of plain requirements, no options or URLs) is `py-runtime-pip-listed` (low), and those
  packages are scanned like the manifest's (Target.runtime_requirements). Anything
  computed (a user's own requirements file, a variable) stays high.

Every check keeps the original finding when it can't parse or resolve something.
"""

from __future__ import annotations

import ast
import dataclasses
import functools
import json
import os
import re
from collections.abc import Callable
from importlib import resources
from pathlib import Path

from sniff_test.analyzers.py_resolve import Resolver, parents
from sniff_test.deps import reqs
from sniff_test.models import Finding, Severity

ENTRY_RULES = ("ha-foreign-entry-data", "ha-foreign-entry-options")
SAFE_KEYS = frozenset({"host", "mac", "name", "unique_id"})
AUTH_FILES = re.compile(r"^(auth|core\.config_entries|onboarding)")
_SPAN = (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


# --- whose config entries ------------------------------------------------------------


def _entries_loop(tree: ast.AST, line: int) -> tuple[ast.Call, str, ast.AST] | None:
    """The innermost loop/comprehension over `….config_entries.async_entries(…)` around
    `line`, as (the call, the loop variable, the loop)."""
    best: tuple[int, ast.Call, str, ast.AST] | None = None
    for n in ast.walk(tree):
        if not isinstance(n, _SPAN) or not (n.lineno <= line <= (n.end_lineno or n.lineno)):
            continue
        gens = (
            [(n.iter, n.target)]
            if isinstance(n, ast.For | ast.AsyncFor)
            else [(g.iter, g.target) for g in n.generators]
        )
        for it, target in gens:
            if (
                isinstance(it, ast.Call)
                and isinstance(it.func, ast.Attribute)
                and it.func.attr == "async_entries"
                and _dotted(it.func.value).endswith("config_entries")
                and isinstance(target, ast.Name)
            ):
                size = (n.end_lineno or n.lineno) - n.lineno
                if best is None or size < best[0]:
                    best = (size, it, target.id, n)
    return (best[1], best[2], best[3]) if best else None


def _own_domain(res: Resolver, rel: str, call: ast.Call, domain: str | None) -> bool:
    arg = (
        call.args[0]
        if call.args
        else next((k.value for k in call.keywords if k.arg == "domain"), None)
    )
    if arg is None:
        return False  # every integration's entries
    # (0.15) a flow's own `self.handler`: the domain in a config flow, the entry's id in an
    # options flow (which matches no domain), never another integration's
    if _dotted(arg) == "self.handler":
        return True
    value = res.value(rel, arg)
    if value is not None:
        return value in own_domains(res, domain)
    if isinstance(arg, ast.Name) and arg.id == "DOMAIN":
        imported = res.imports(rel).get("DOMAIN")
        # from homeassistant.components.<x> import DOMAIN is another integration's
        return imported is None or imported[0].startswith(".")
    return False


def own_domains(res: Resolver, domain: str | None) -> frozenset[str]:
    """The manifest's domain, plus the domain of every manifest.json inside the app's
    folder whose domain starts with the app's own (`<domain>_inverse`): an app can ship
    sub-integrations of its own (a real one ships three), whose entries are its own too."""
    if res.domains is None:
        found: set[str] = set()
        for m in sorted(res.root.rglob("manifest.json"))[:50]:
            if m.is_symlink() or not m.is_file():
                continue
            try:
                d = json.loads(m.read_text(encoding="utf-8", errors="replace")).get("domain")
            except (OSError, ValueError, AttributeError):
                continue
            if isinstance(d, str) and d:
                found.add(d)
        res.domains = frozenset(found)
    if not domain:
        return frozenset()
    # Only names under the app's own (`<domain>_x`): a nested manifest claiming another
    # domain ("mqtt") must not make that integration's entries look like the app's. And
    # never one of HA's built-in domains: an app `google` shipping a nested
    # `google_assistant` manifest doesn't make Google Assistant's entries its own.
    builtin = ha_domains()
    return frozenset(
        {domain} | {d for d in res.domains if d.startswith(f"{domain}_") and d not in builtin}
    )


@functools.cache
def ha_domains() -> frozenset[str]:
    """Home Assistant's built-in integration domains (data/ha_domains.txt, made by
    scripts/ha_domains.py from HA's source tree)."""
    text = (resources.files("sniff_test") / "data" / "ha_domains.txt").read_text("utf-8")
    return frozenset(ln for ln in text.splitlines() if ln and not ln.startswith("#"))


def _safe_key(res: Resolver, rel: str, node: ast.expr) -> bool:
    key = res.value(rel, node) or res.ha_const(rel, node)
    return key in SAFE_KEYS


def _only_safe_fields(res: Resolver, rel: str, tree: ast.AST, line: int, var: str) -> bool:
    """Every `<var>.data` on `line` is `.get(<safe key>[, default])` or `[<safe key>]`."""
    up = parents(tree)
    uses = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == "data"
        and n.lineno == line
        and isinstance(n.value, ast.Name)
        and n.value.id == var
    ]
    if not uses:
        return False
    for n in uses:
        p = up.get(n)
        if isinstance(p, ast.Subscript) and p.value is n:
            if not _safe_key(res, rel, p.slice):
                return False
        elif isinstance(p, ast.Attribute) and p.attr == "get":
            call = up.get(p)
            if not (
                isinstance(call, ast.Call)
                and call.func is p
                and call.args
                and len(call.args) <= 2
                and not call.keywords
                and _safe_key(res, rel, call.args[0])
            ):
                return False
        else:
            return False
    return True


# (0.15.1, #45) A foreign entry read only to answer yes or no: the data or options feed
# nothing but a test (`in`, `==`, `isinstance`, a truth test, any()/all()) that decides a
# branch, and the loop keeps nothing of the entry but its title or ID.
_TEST_OPS = (ast.In, ast.NotIn, ast.Eq, ast.NotEq, ast.Is, ast.IsNot)
_KEPT_FIELDS = frozenset({"title", "entry_id", "domain", "unique_id"})
_PICKS = frozenset({"values", "keys", "get"})
_TEXT_METHODS = frozenset({"strip", "lstrip", "rstrip", "lower", "upper", "casefold"})
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)


def _decides_a_branch(node: ast.AST, up: dict[ast.AST, ast.AST]) -> bool:
    """`node` ends in a test that only picks a branch, through not/and/or/any()/all()."""
    while True:
        p = up.get(node)
        if isinstance(p, ast.BoolOp) or (isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)):
            node = p
            continue
        if isinstance(p, ast.If | ast.While | ast.IfExp | ast.Assert) and p.test is node:
            return True
        if isinstance(p, ast.comprehension) and node in p.ifs:
            return True
        if isinstance(p, ast.GeneratorExp) and p.elt is node:
            call = up.get(p)
            if (
                isinstance(call, ast.Call)
                and _dotted(call.func) in ("any", "all")
                and call.args == [p]
                and not call.keywords
            ):
                node = call
                continue
        return False


def _loads(scope: ast.AST, name: str) -> tuple[list[ast.Name], int]:
    names = [n for n in ast.walk(scope) if isinstance(n, ast.Name) and n.id == name]
    stores = sum(1 for n in names if not isinstance(n.ctx, ast.Load))
    return [n for n in names if isinstance(n.ctx, ast.Load)], stores


def _scope(node: ast.AST, up: dict[ast.AST, ast.AST]) -> ast.AST | None:
    p = up.get(node)
    while p is not None and not isinstance(p, _SCOPES):
        p = up.get(p)
    return p


def _only_tested(node: ast.AST, up: dict[ast.AST, ast.AST], depth: int = 0) -> bool:
    """Everything `node` (entry data, or something picked from it) flows into is a test
    that decides a branch. Any other use (a call, a return, a store we can't follow)
    is a no."""
    if depth > 12:
        return False
    p = up.get(node)
    nxt = depth + 1
    if isinstance(p, ast.Attribute) and p.value is node:
        call = up.get(p)
        if p.attr in ("startswith", "endswith"):
            return isinstance(call, ast.Call) and call.func is p and _decides_a_branch(call, up)
        return (
            isinstance(call, ast.Call)
            and call.func is p
            and p.attr in _PICKS | _TEXT_METHODS
            and not call.keywords
            and _only_tested(call, up, nxt)
        )
    if isinstance(p, ast.Subscript):
        return p.value is node and _only_tested(p, up, nxt)
    if isinstance(p, ast.Starred):
        return isinstance(up.get(p), ast.Tuple | ast.List | ast.Set) and _only_tested(p, up, nxt)
    if isinstance(p, ast.Tuple | ast.List | ast.Set):
        return _only_tested(p, up, nxt)
    if isinstance(p, ast.BinOp):
        return isinstance(p.op, ast.Add) and _only_tested(p, up, nxt)
    if isinstance(p, ast.Compare):
        return all(isinstance(op, _TEST_OPS) for op in p.ops) and _decides_a_branch(p, up)
    if isinstance(p, ast.Call):
        return (
            _dotted(p.func) == "isinstance"
            and len(p.args) == 2
            and p.args[0] is node
            and _decides_a_branch(p, up)
        )
    if isinstance(p, ast.comprehension):
        if p.iter is not node or not isinstance(p.target, ast.Name):
            return False
        gen = up.get(p)
        if gen is None:
            return False
        loads, _ = _loads(gen, p.target.id)
        return all(_only_tested(n, up, nxt) for n in loads)
    if isinstance(p, ast.Assign):
        if p.value is not node or len(p.targets) != 1 or not isinstance(p.targets[0], ast.Name):
            return False
        scope = _scope(p, up)
        if scope is None:
            return False
        loads, stores = _loads(scope, p.targets[0].id)
        return stores == 1 and all(_only_tested(n, up, nxt) for n in loads)
    return _decides_a_branch(node, up)


def _only_yes_no(tree: ast.AST, line: int, var: str, loop: ast.AST, field: str) -> bool:
    """Every `<var>.<field>` on `line` only feeds a yes/no test, and everywhere else in
    the loop the entry is used only for its title or ID (or its data and options,
    which their own findings cover)."""
    up = parents(tree)
    uses = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute)
        and n.attr == field
        and n.lineno == line
        and isinstance(n.value, ast.Name)
        and n.value.id == var
    ]
    if not uses or not all(_only_tested(n, up) for n in uses):
        return False
    for n in ast.walk(loop):
        if isinstance(n, ast.Name) and n.id == var and isinstance(n.ctx, ast.Load):
            p = up.get(n)
            if not (isinstance(p, ast.Attribute) and p.attr in _KEPT_FIELDS | {"data", "options"}):
                return False
            gp = up.get(p)
            if isinstance(gp, ast.Call) and gp.func is p:
                return False
    return True


def entry_finding_dropped(f: Finding, res: Resolver, domain: str | None) -> bool:
    if f.rule_id not in ENTRY_RULES or not f.file or not f.line:
        return False
    tree = res.tree(f.file)
    if tree is None:
        return False
    found = _entries_loop(tree, f.line)
    if found is None:
        return False
    call, var, loop = found
    if _own_domain(res, f.file, call, domain):
        return True
    field = "data" if f.rule_id == "ha-foreign-entry-data" else "options"
    if _only_yes_no(tree, f.line, var, loop, field):
        return True
    return f.rule_id == "ha-foreign-entry-data" and _only_safe_fields(
        res, f.file, tree, f.line, var
    )


# --- .storage in three levels --------------------------------------------------------


def _prefix(res: Resolver, rel: str, node: ast.expr) -> str:
    """As much of the string's start as is certain ("" when nothing is)."""
    if (v := res.value(rel, node)) is not None:
        return v
    if isinstance(node, ast.JoinedStr):
        out = ""
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                out += part.value
            elif isinstance(part, ast.FormattedValue) and (
                (s := res.value(rel, part.value)) is not None
            ):
                out += s
            else:
                break
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _prefix(res, rel, node.left)
        if (v := res.value(rel, node.left)) is not None:
            return v + _prefix(res, rel, node.right)
        return left
    return ""


def _storage_names(res: Resolver, rel: str, tree: ast.AST, line: int) -> list[str | None]:
    """What follows `.storage` in each path built on `line`: the certain start of the
    name ("" when unknown), or None for the bare folder."""
    out: list[str | None] = []
    up = parents(tree)
    for n in ast.walk(tree):
        if getattr(n, "lineno", None) != line:
            continue
        if isinstance(n, ast.Call):
            args = n.args
            for i, a in enumerate(args):
                if res.value(rel, a) in (".storage", "/config/.storage"):
                    out.append(_prefix(res, rel, args[i + 1]) if i + 1 < len(args) else None)
        elif (
            isinstance(n, ast.BinOp)
            and isinstance(n.op, ast.Div)
            and (
                res.value(rel, n.left) == ".storage"
                or _prefix(res, rel, n.left).endswith("/.storage")
            )
        ):
            out.append(_prefix(res, rel, n.right))
        if isinstance(n, ast.Constant | ast.JoinedStr) and not isinstance(
            up.get(n), ast.JoinedStr | ast.FormattedValue
        ):
            text = _prefix(res, rel, n)  # type: ignore[arg-type]
            m = re.match(r"^(?:/config/)?\.storage[\\/](.*)$", text, re.S)
            if m:
                out.append(m[1])
    return out


def _is_own(name: str, domain: str | None) -> bool:
    if not domain or not name.startswith(domain):
        return False
    rest = name[len(domain) :]
    return rest == "" or rest[0] in "._-/"


def storage_level(f: Finding, res: Resolver, domain: str | None) -> Finding | None:
    """A replacement for an `ha-raw-storage-access` finding, or None to keep it."""
    if f.rule_id != "ha-raw-storage-access" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    names = _storage_names(res, f.file, tree, f.line)
    if not names or any(n is None or n == "" for n in names):
        return None  # the whole folder, or a name we can't read: medium
    if any(AUTH_FILES.match(n) for n in names):  # type: ignore[arg-type]
        return dataclasses.replace(
            f,
            rule_id="ha-read-auth-storage",
            title="Reads HA auth/credential storage",
            severity=Severity.HIGH,
            message=(
                "Builds a path to Home Assistant's auth or config-entry storage files. "
                "These hold password hashes, refresh tokens, and every integration's "
                "credentials."
            ),
        )
    if all(_is_own(n, domain) for n in names):  # type: ignore[arg-type]
        return own_storage(f)
    return None


def own_storage(f: Finding) -> Finding:
    """Info, not scored (user decision 2026-11-17): HA has no developer page for the
    `Store` helper and no rule against writing into `.storage`, so this is a description
    of what the code does, not a practice finding."""
    return dataclasses.replace(
        f,
        rule_id="ha-own-storage-path",
        title="Builds its own .storage path by hand",
        severity=Severity.INFO,
        message=(
            "Builds a path to its own file in Home Assistant's .storage folder itself, "
            "instead of going through the homeassistant.helpers.storage.Store helper."
        ),
    )


# --- packages installed while running ------------------------------------------------


_INSTALLERS = frozenset(
    {
        "async_process_requirements",
        "install_package",
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "create_subprocess_exec",
        "main",
    }
)


def _strings(res: Resolver, rel: str, node: ast.expr) -> list[str] | None:
    if not isinstance(node, ast.List | ast.Tuple):
        return None
    out = [res.value(rel, e) for e in node.elts]
    return None if any(v is None for v in out) else out  # type: ignore[return-value]


def _plain(specs: list[str]) -> bool:
    return bool(specs) and all(reqs.parse(s).kind is reqs.ReqKind.PLAIN for s in specs)


def _listed_packages(res: Resolver, rel: str, call: ast.Call) -> list[str] | None:
    name = _dotted(call.func).rsplit(".", 1)[-1]
    if name == "async_process_requirements":
        arg = (
            call.args[2]
            if len(call.args) > 2
            else next((k.value for k in call.keywords if k.arg == "requirements"), None)
        )
        specs = _strings(res, rel, arg) if arg is not None else None
        return specs if specs is not None and _plain(specs) else None
    if name == "install_package":
        spec = res.value(rel, call.args[0]) if call.args else None
        return [spec] if spec is not None and _plain([spec]) else None
    if call.args and isinstance(call.args[0], ast.List | ast.Tuple):  # subprocess argv
        argv = call.args[0].elts
    elif name == "create_subprocess_exec":
        argv = call.args
    else:
        return None
    words: list[str] = []
    for e in argv:
        if _dotted(e) == "sys.executable":
            words.append("python")
        elif (v := res.value(rel, e)) is not None:
            words.append(v)
        else:
            return None
    if "install" not in words or not ({"pip", "pip3"} & set(words)):
        return None
    specs = words[words.index("install") + 1 :]
    if any(s.startswith("-") for s in specs):
        return None  # options (an index URL, a requirements file): not just names
    return specs if _plain(specs) else None


def pip_listed(f: Finding, res: Resolver) -> tuple[Finding, list[str]] | None:
    if f.rule_id != "py-runtime-pip" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and n.lineno == f.line
        and _dotted(n.func).rsplit(".", 1)[-1] in _INSTALLERS
    ]
    found = [p for c in calls if (p := _listed_packages(res, f.file, c)) is not None]
    if len(calls) != 1 or len(found) != 1:
        return None  # several installers on the line, or one we can't read: keep it high
    packages = found[0]
    shown = ", ".join(packages[:6]) + (" …" if len(packages) > 6 else "")
    return (
        dataclasses.replace(
            f,
            rule_id="py-runtime-pip-listed",
            title="Installs named packages at runtime",
            severity=Severity.LOW,
            message=(
                "Installs Python packages while running instead of declaring them in "
                f"manifest.json. The packages are fixed in the code ({shown}), so Barkley "
                "checked them like the declared ones."
            ),
        ),
        packages,
    )


# --- secrets.yaml: HA's file, or text and the app's own copy (issue #15) ---------------

_SECRETS = re.compile(r"secrets\.yaml")
_LOG_CALLS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
_BLOCKS = (
    ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.AsyncFor,
    ast.While, ast.With, ast.AsyncWith, ast.Try, ast.Match,
)  # fmt: skip


def _hops(node: ast.expr) -> int | None:
    """How many folders up from the file a path expression built from `__file__` is
    (`Path(__file__)` 0, `.parent` 1, `.parents[1]` 2, `os.path.dirname` 1, a `/ "x"`
    one down, `/ ".."` one up), or None when it isn't plainly built from `__file__`."""
    if isinstance(node, ast.Name):
        return 0 if node.id == "__file__" else None
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        h = _hops(node.value)
        return None if h is None else h + 1
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "parents"
        and isinstance(node.slice, ast.Constant)
        and type(node.slice.value) is int
        and node.slice.value >= 0
    ):
        h = _hops(node.value.value)
        return None if h is None else h + node.slice.value + 1
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        h = _hops(node.left)
        step = _step(node.right)
        return None if h is None or step is None else h + step
    if isinstance(node, ast.Call):
        name = _dotted(node.func)
        if name.endswith(("resolve", "absolute")) and isinstance(node.func, ast.Attribute):
            return _hops(node.func.value) if not node.args else None
        if len(node.args) != 1 or node.keywords:
            if name in ("os.path.join", "path.join", "join") and node.args:
                return _joined(node.args)
            return None
        arg = node.args[0]
        if name in ("Path", "pathlib.Path", "PurePath", "os.path.abspath", "os.path.realpath",
                    "abspath", "realpath"):  # fmt: skip
            return _hops(arg)
        if name in ("os.path.dirname", "dirname", "path.dirname"):
            h = _hops(arg)
            return None if h is None else h + 1
    return None


def _step(node: ast.expr) -> int | None:
    """A fixed path part: ".." one up (+1), a plain name one down (-1)."""
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return None
    total = 0
    for part in node.value.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        total += 1 if part == ".." else -1
    if node.value.startswith(("/", "\\")) or ":" in node.value:
        return None  # an absolute path: not relative to the file any more
    return total


def _joined(args: list[ast.expr]) -> int | None:
    h = _hops(args[0])
    if h is None:
        return None
    for a in args[1:-1]:
        step = _step(a)
        if step is None:
            return None
        h += step
    return h


def _own_copy(const: ast.Constant, up: dict[ast.AST, ast.AST], depth: int) -> bool:
    """`const` ("secrets.yaml") is the last part of a path built from `__file__` that stays
    inside the app's folder: `depth` is how many folders the file sits below it. HA's
    real secrets.yaml is above the app (config/custom_components/<domain>/), so a path
    that climbs out of the app keeps the finding."""
    parent = up.get(const)
    if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div) and parent.right is const:
        h = _hops(parent.left)
    elif (
        isinstance(parent, ast.Call)
        and _dotted(parent.func) in ("os.path.join", "path.join", "join")
        and parent.args
        and parent.args[-1] is const
        and len(parent.args) >= 2
    ):
        h = _joined(parent.args)
    else:
        return False
    if h is None or _step(const) is None or const.value.replace("\\", "/") != "secrets.yaml":
        return False
    return h - 1 <= depth  # h = 1 is the file's own folder


def _prose(const: ast.Constant, up: dict[ast.AST, ast.AST]) -> bool:
    """Text about secrets.yaml, not a path to it: a message (it has spaces), or a string
    passed straight to a log call or a raised exception. Passing through any other call
    on the way up (`_LOGGER.info("%s", open("/config/secrets.yaml").read())`) keeps it."""
    if any(ch.isspace() for ch in const.value):
        return True
    node: ast.AST = const
    while True:
        parent = up.get(node)
        if isinstance(parent, (ast.JoinedStr, ast.FormattedValue, ast.Tuple, ast.keyword)):
            node = parent
            continue
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, (ast.Mod, ast.Add)):
            node = parent
            continue
        if isinstance(parent, ast.Call) and node is not parent.func:
            if isinstance(parent.func, ast.Attribute) and parent.func.attr in _LOG_CALLS:
                return True
            return isinstance(up.get(parent), ast.Raise)  # raise SomeError("…secrets.yaml")
        return False


_AUTH_TEXT = re.compile(
    r"\.storage[\\/](?:auth|core\.config_entries|onboarding)|auth_provider\.homeassistant"
)


def secrets_dropped(f: Finding, res: Resolver) -> bool:
    """`ha-read-secrets` where every `secrets.yaml` string in the matched statement is
    message text, or the path is the app's own copy next to its code (issue #15: a test
    script's `Path(__file__).resolve().parent / "secrets.yaml"`); `ha-read-auth-storage`
    where every matching string is message text (a docstring, a log line, an error).
    Anything we can't read plainly keeps the finding."""
    if f.rule_id == "ha-read-secrets":
        rx, own_copy = _SECRETS, True
    elif f.rule_id == "ha-read-auth-storage" and f.analyzer == "semgrep":
        rx, own_copy = _AUTH_TEXT, False
    else:
        return False
    if not f.file or not f.line:
        return False
    tree = res.tree(f.file)
    if tree is None:
        return False
    stmts = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.stmt)
        and not isinstance(n, _BLOCKS)
        and n.lineno <= f.line <= (n.end_lineno or n.lineno)
    ]
    if not stmts:
        return False
    stmt = min(stmts, key=lambda n: (n.end_lineno or n.lineno) - n.lineno)
    up = parents(tree)
    hits = [
        n
        for n in ast.walk(stmt)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and rx.search(n.value)
    ]
    if not hits:
        return False  # the name came through a constant: keep
    depth = len(Path(f.file).parts) - 1
    return all(_prose(c, up) or (own_copy and _own_copy(c, up, depth)) for c in hits)


# --- (0.15) one named entry of secrets.yaml -------------------------------------------------

ONE_ENTRY_RULE = "ha-read-own-secret"


def own_secret_key(f: Finding, res: Resolver) -> str | None:
    """`ha-read-secrets` where the loaded file is held in one name, and every use of that
    name in the function is a lookup of one fixed key (`secrets.get(KEY_NAME)`,
    `secrets["x"]`, the key a constant Barkley can read) or a test of it (`if not
    secrets`, `isinstance(secrets, dict)`). The other entries never leave the function.
    Returns the key, else None. (5 real "data leaving" pairings read the app's own key,
    such as an encryption key the user set for it.)"""
    if f.rule_id != "ha-read-secrets" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    up = parents(tree)
    stmts = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Assign) and n.lineno <= f.line <= (n.end_lineno or n.lineno)
        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
    ]  # fmt: skip
    if len(stmts) != 1 or (func := _enclosing(stmts[0], up)) is None:
        return None
    name = stmts[0].targets[0].id  # type: ignore[attr-defined]
    stores = [n for n in ast.walk(func) if isinstance(n, ast.Name) and n.id == name
              and not isinstance(n.ctx, ast.Load)]  # fmt: skip
    if len(stores) != 1:
        return None
    keys: set[str] = set()
    for n in ast.walk(func):
        if not (isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)):
            continue
        p = up.get(n)
        if _none_test(n, up):
            continue
        if (
            isinstance(p, ast.Call)
            and isinstance(p.func, ast.Name)
            and p.func.id == "isinstance"
            and p.args
            and p.args[0] is n
        ):
            continue
        key_node: ast.expr | None = None
        if isinstance(p, ast.Subscript) and p.value is n:
            key_node = p.slice
        elif isinstance(p, ast.Attribute) and p.value is n and p.attr == "get":
            call = up.get(p)
            if isinstance(call, ast.Call) and call.func is p and call.args and not call.keywords:
                key_node = call.args[0]
        key = res.value(f.file, key_node) if key_node is not None else None
        if not isinstance(key, str) or not key:
            return None
        keys.add(key)
    return next(iter(keys)) if len(keys) == 1 else None


def reads_own_secret(f: Finding, key: str) -> Finding:
    return dataclasses.replace(
        f,
        rule_id=ONE_ENTRY_RULE,
        title="Reads one named entry from your secrets file",
        severity=Severity.MEDIUM,
        message=(
            f"Opens secrets.yaml and reads only the entry named {key[:60]!r}. In the "
            "function that opens it, Barkley saw no other entry used."
        ),
    )


# --- (0.15) unpickling data the app stored ------------------------------------------------

PICKLE_RULE = "py-pickle-stored"
_DECODE_MODULES = frozenset({"base64", "binascii", "zlib", "lzma", "bz2", "gzip", "codecs"})
_DECODE_METHODS = frozenset({"encode", "decode", "fromhex"})


def _stored_origin(node: ast.expr, func: ast.AST, res: Resolver, rel: str, depth: int = 0) -> bool:
    """The encoded data at `node` comes from a parameter of `func` (or `self`), through
    decoding steps and names given one value: data the app was handed or kept, not text
    written in it. A constant, a file read or anything else Barkley can't follow: False."""
    if depth > 8:
        return False
    if res.value(rel, node) is not None or isinstance(node, ast.Constant):
        return False  # written in the app
    if isinstance(node, ast.Call):
        f = node.func
        mod = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else ""
        if mod in _DECODE_MODULES or (isinstance(f, ast.Name) and f.id in ("bytes", "str")):
            return bool(node.args) and _stored_origin(node.args[0], func, res, rel, depth + 1)
        if isinstance(f, ast.Attribute) and f.attr in _DECODE_METHODS:
            inner = node.args[0] if f.attr == "fromhex" and node.args else f.value
            return _stored_origin(inner, func, res, rel, depth + 1)
        return False
    if isinstance(node, ast.Subscript):
        return _stored_origin(node.value, func, res, rel, depth + 1)
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name) and node.value.id == "self":
            # `self.blob`: not when the file gives that attribute a value written in it
            tree = res.tree(rel)
            for n in ast.walk(tree) if tree is not None else ():
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    if any((isinstance(t, ast.Attribute) and t.attr == node.attr)
                           or (isinstance(t, ast.Name) and t.id == node.attr)
                           for t in targets) and _written(n.value, res, rel):  # fmt: skip
                        return False
        return _stored_origin(node.value, func, res, rel, depth + 1)
    if isinstance(node, ast.Name):
        args = func.args  # type: ignore[attr-defined]
        params = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
        stores = [n for n in ast.walk(func) if isinstance(n, ast.Name) and n.id == node.id
                  and not isinstance(n.ctx, ast.Load)]  # fmt: skip
        if node.id in params:
            # the value it was handed, never replaced, and no encoded default
            defaults = [*args.defaults, *(d for d in args.kw_defaults if d is not None)]
            return not stores and not any(_written(d, res, rel) for d in defaults)
        if node.id == "self":
            return True
        if len(stores) != 1:
            return False
        up = parents(func)
        assign = up.get(stores[0])
        if isinstance(assign, ast.Assign) and len(assign.targets) == 1:
            return _stored_origin(assign.value, func, res, rel, depth + 1)
        return False
    return False


def _written(node: ast.expr, res: Resolver, rel: str) -> bool:
    """Text or bytes written in the app (a literal anywhere inside, or a constant)."""
    return any(
        (isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and len(n.value) > 16)
        or (isinstance(n, (ast.Name, ast.Attribute)) and res.value(rel, n) is not None)
        for n in ast.walk(node)
    )


def pickle_of_stored(f: Finding, res: Resolver) -> bool:
    """`py-b64-exec` whose every sink on the line is `pickle.loads` of data that came from
    a parameter or the object itself (a cookie jar the app saved, a unique id it built):
    unsafe to unpickle if someone else can change that data, but not hidden code. Code
    written in the app as encoded text, or read from a file it ships, keeps the finding."""
    if f.rule_id != "py-b64-exec" or not f.file or not f.line:
        return False
    tree = res.tree(f.file)
    if tree is None:
        return False
    up = parents(tree)
    sinks = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and n.lineno <= f.line <= (n.end_lineno or n.lineno)
        and isinstance(n.func, ast.Attribute) and n.func.attr in ("loads", "load")
        and isinstance(n.func.value, ast.Name) and n.func.value.id in ("pickle", "marshal")
    ]  # fmt: skip
    if not sinks or any(n.func.value.id != "pickle" or not n.args for n in sinks):  # type: ignore[attr-defined]
        return False
    for n in sinks:
        func = _enclosing(n, up)
        if func is None or not _stored_origin(n.args[0], func, res, f.file):
            return False
    return True


def stored_pickle(f: Finding) -> Finding:
    return dataclasses.replace(
        f,
        rule_id=PICKLE_RULE,
        title="Unpickles data it stored",
        severity=Severity.MEDIUM,
        tags=frozenset(),
        message=(
            "Decodes data it was handed or kept and loads it with pickle. Pickle can run "
            "code while loading, so whoever can change that data could run code in Home "
            "Assistant. The data isn't written in the code, so this is not hidden code."
        ),
    )


# --- test code no runtime module imports ---------------------------------------------

_TEST_DIRS = frozenset({"test", "tests", "testing"})


def _looks_like_test(rel: str) -> bool:
    p = Path(rel)
    name = p.name
    return (
        bool(_TEST_DIRS & set(p.parts[:-1]))
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    )


_SCRIPT_DIRS = frozenset({"scripts", "script", "tools", "examples", "example", "dev"})


def looks_like_a_script(rel: str) -> bool:
    """(0.15) A developer's own helper: a file in a scripts/tools/examples folder, or
    named like a test without the underscore (`TestLogin.py`)."""
    p = Path(rel)
    return bool(_SCRIPT_DIRS & set(p.parts[:-1])) or p.name.lower().startswith("test")


def test_only_files(res: Resolver, also: Callable[[str], bool] | None = None) -> frozenset[str]:
    """`also`: a wider test for "looks like a test" (the requests list also sets
    developer scripts aside; findings keep the narrow test).
    Python files that look like tests (a test folder, test_*.py, conftest.py) and that
    no other module of the app imports or names. Home Assistant imports an integration's
    package and its platforms; a test file nothing imports is never loaded by it."""
    files = sorted(
        p.relative_to(res.root).as_posix()
        for p in res.root.rglob("*.py")
        if p.is_file() and not p.is_symlink()
    )[:5000]
    tests = {r for r in files if _looks_like_test(r) or (also is not None and also(r))}
    if not tests:
        return frozenset()
    used: set[str] = set()
    for rel in files:
        if rel in tests:
            continue
        tree = res.tree(rel)
        if tree is None:
            return frozenset()  # can't tell what an unreadable module imports
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                target = res._module_file(rel, n.level, n.module)
                if target:
                    used.add(target)
                for a in n.names:  # from . import tests  /  from .tests import helper
                    mod = f"{n.module}.{a.name}" if n.module else a.name
                    sub = res._module_file(rel, n.level, mod)
                    if sub:
                        used.add(sub)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    segs = a.name.split(".")
                    if any(seg in _TEST_DIRS or seg.startswith("test_") for seg in segs):
                        return frozenset()  # an absolute import of a test module: unsure
            elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                for t in tests:  # import_module("…tests…") or a path string
                    stem = Path(t).with_suffix("").as_posix()
                    if stem.replace("/", ".") in n.value or stem in n.value:
                        used.add(t)
    return frozenset(tests - used)


# --- the Supervisor token: read, or only checked for ----------------------------------


def _env_read(node: ast.AST) -> bool:
    if not isinstance(node, (ast.Call, ast.Subscript)):
        return False
    text = _dotted(node.func if isinstance(node, ast.Call) else node.value)
    return text in ("os.environ.get", "os.getenv", "getenv", "environ.get", "os.environ", "environ")


def supervisor_presence_only(f: Finding, res: Resolver) -> bool:
    """`ha-supervisor-token` where every read of the variable on that line is only a
    test of whether it is set (`if os.environ.get("SUPERVISOR_TOKEN"):`, `bool(…)`,
    `… is None`, `not …`): the token's value is never kept or sent."""
    if f.rule_id != "ha-supervisor-token" or not f.file or not f.line:
        return False
    tree = res.tree(f.file)
    if tree is None:
        return False
    up = parents(tree)
    reads = [
        n
        for n in ast.walk(tree)
        if _env_read(n)
        and getattr(n, "lineno", 0) <= f.line <= (getattr(n, "end_lineno", 0) or 0)
        and any(
            isinstance(c, ast.Constant) and c.value in ("SUPERVISOR_TOKEN", "HASSIO_TOKEN")
            for c in ast.walk(n)
        )
    ]
    if not reads:
        return False

    def tested(n: ast.AST) -> bool:
        p = up.get(n)
        while isinstance(p, ast.BoolOp) or (
            isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not)
        ):
            if isinstance(p, ast.BoolOp):
                q = up.get(p)
                # `a or b` as a value passes a token on; only inside a test is it a check
                if (
                    not (isinstance(q, (ast.If, ast.While, ast.IfExp, ast.Assert)) and q.test is p)
                    and not (isinstance(q, ast.UnaryOp) and isinstance(q.op, ast.Not))
                    and not (isinstance(q, ast.Call) and _dotted(q.func) == "bool")
                ):
                    return False
            n, p = p, up.get(p)
        if isinstance(p, (ast.If, ast.While, ast.IfExp, ast.Assert)) and p.test is n:
            return True
        if isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not):
            return True
        if isinstance(p, ast.Call) and _dotted(p.func) == "bool" and p.args == [n]:
            return True
        if isinstance(p, ast.Compare) and all(isinstance(o, (ast.Is, ast.IsNot)) for o in p.ops):
            return all(isinstance(c, ast.Constant) and c.value is None for c in p.comparators)
        return False

    return all(tested(n) for n in reads)


# --- (0.15) sent to the Supervisor on this box, not off it --------------------------------

# The methods `ha-exfil-taint` counts as sending (rules/python/exfil-taint.yaml)
_SEND = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "request", "ws_connect", "urlopen"}
)
# The Supervisor's own name inside Home Assistant's network, and its old one. The slash
# makes the host certain: "http://supervisor.example/" must not pass.
_SUPERVISOR_URL = re.compile(r"^http://(supervisor|hassio)/")


def supervisor_only(f: Finding, res: Resolver) -> str | None:
    """`ha-exfil-taint` whose every sending call on that line names the Supervisor as a
    literal address (`session.get("http://supervisor/addons", headers=…)`): the data
    goes to the Supervisor on the same box, the party the Supervisor's key is meant for,
    so nothing leaves the box. Returns the certain start of the address, else None. An
    address held in a variable Barkley can't resolve keeps the finding."""
    if f.rule_id != "ha-exfil-taint" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    urls: list[str] = []
    for n in ast.walk(tree):
        if not (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in (*_SEND, "Request")
            and n.lineno <= f.line <= (n.end_lineno or n.lineno)
        ):
            continue
        start = _to_supervisor(res, f.file, n, tree)
        if not start:
            return None
        urls.append(start)
    return urls[0] if urls else None


LOCAL_RULE = "ha-supervisor-token-local"


def _to_supervisor(
    res: Resolver, rel: str, call: ast.Call, tree: ast.AST | None = None, depth: int = 0
) -> str:
    """The certain start of a sending call's address when it names the Supervisor.
    (0.15) `urllib.request.Request("http://supervisor/…", …)` counts, and so does
    `urlopen(request)` where `request` is given exactly one value in the function, such a
    `Request(…)` (a real integration announced itself to the Supervisor that way)."""
    if not (isinstance(call.func, ast.Attribute) and call.func.attr in (*_SEND, "Request")):
        return ""
    addr = next((k.value for k in call.keywords if k.arg == "url"), None)
    if addr is None and call.args:
        addr = call.args[1] if call.func.attr == "request" and len(call.args) > 1 else call.args[0]
    if (
        isinstance(addr, ast.Name)
        and call.func.attr == "urlopen"
        and tree is not None
        and depth == 0
        and (req := _single_request(tree, call, addr.id)) is not None
    ):
        return _to_supervisor(res, rel, req, tree, 1)
    start = _prefix(res, rel, addr) if addr is not None else ""
    return start if _SUPERVISOR_URL.match(start) else ""


def _single_request(tree: ast.AST, call: ast.Call, name: str) -> ast.Call | None:
    """The `Request(…)` that `name` holds at `call`: the only value it is given in the
    function around the call (any other assignment, or none: None)."""
    up = parents(tree)
    func = _enclosing(call, up)
    if func is None:
        return None
    stores = [
        n
        for n in ast.walk(func)
        if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)
    ]
    if len(stores) != 1:
        return None
    assign = up.get(stores[0])
    if not (isinstance(assign, ast.Assign) and len(assign.targets) == 1):
        return None
    value = assign.value
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr == "Request"
    ):
        return value
    return None


def supervisor_token_stays(f: Finding, res: Resolver) -> str | None:
    """`ha-supervisor-token` whose value never leaves the function that reads it, except
    to the Supervisor: it is kept in one local name, and every use of that name is a test
    of whether it is set, or sits inside a sending call whose literal address is the
    Supervisor. Returns that address, else None (returned, stored, passed to another
    function or sent anywhere else: None)."""
    if f.rule_id != "ha-supervisor-token" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    up = parents(tree)
    stmts = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Assign) and n.lineno <= f.line <= (n.end_lineno or n.lineno)
        and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
        and any(_env_read(c) for c in ast.walk(n.value))
    ]  # fmt: skip
    if len(stmts) != 1 or (func := _enclosing(stmts[0], up)) is None:
        return None
    name = stmts[0].targets[0].id  # type: ignore[attr-defined]
    stores = [n for n in ast.walk(func) if isinstance(n, ast.Name) and n.id == name
              and not isinstance(n.ctx, ast.Load)]  # fmt: skip
    if len(stores) != 1:
        return None  # assigned again somewhere: not certain what it holds
    url = ""
    for n in ast.walk(func):
        if not (isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load)):
            continue
        if _none_test(n, up):
            continue
        p, hit = up.get(n), ""
        while p is not None and p is not func and not hit:
            if isinstance(p, ast.Call):
                hit = _to_supervisor(res, f.file, p)
                if not hit and not (isinstance(p.func, ast.Name) and p.func.id in ("str", "dict")):
                    return None  # handed to some other call
            p = up.get(p)
        if not hit:
            return None
        url = url or hit
    return url or None


def sent_to_supervisor(f: Finding, url: str) -> Finding:
    """The Supervisor's key, used only to ask the Supervisor on the same box."""
    return dataclasses.replace(
        f,
        rule_id=LOCAL_RULE,
        title="Asks the Supervisor with the Supervisor's key",
        message=(
            "Reads the Supervisor API token from the environment and sends it to the "
            f"Supervisor on this box ({url}), which is who the key is for. In the function "
            "that reads it, Barkley saw it go nowhere else."
        ),
    )


# --- (0.14.1, #21) checking a login token sent to the app --------------------------------

CHECK_RULE = "ha-auth-token-check"
_CHECK_CALLS = frozenset({"async_validate_access_token", "async_get_refresh_token"})
# What a check may read from the token it found: whose it is, nothing secret (.token and
# .jwt_key are the token itself and the key that signs its access tokens)
_CHECK_ATTRS = frozenset({"user", "id", "user_id"})


def _none_test(node: ast.AST, up: dict[ast.AST, ast.AST]) -> bool:
    """`node` is only tested: `node is None`, `node is not None`, `not node`, `if node:`."""
    p = up.get(node)
    if isinstance(p, ast.Compare) and len(p.ops) == 1 and isinstance(p.ops[0], (ast.Is, ast.IsNot)):
        other = p.comparators[0] if p.left is node else p.left
        return isinstance(other, ast.Constant) and other.value is None
    if isinstance(p, ast.UnaryOp) and isinstance(p.op, ast.Not):
        return True
    return isinstance(p, (ast.If, ast.While, ast.IfExp, ast.Assert)) and p.test is node


def _enclosing(node: ast.AST, up: dict[ast.AST, ast.AST]) -> ast.AST | None:
    while node in up:
        node = up[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    return None


def token_check_only(f: Finding, res: Resolver) -> Finding | None:
    """An `ha-auth-internals` hit that only checks a token sent to the app becomes
    `ha-auth-token-check` (low, never paired with a destination): the call's result is
    only tested for None, or kept in one name that is only tested or read for `.user`,
    `.id` or `.user_id`, as Home Assistant's own signed-link check does. Anything else
    (the token itself, its signing key, the object passed on) stays as it is."""
    if f.rule_id != "ha-auth-internals" or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    up = parents(tree)
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in _CHECK_CALLS
        and n.func.lineno == f.line
        and isinstance(n.func.value, ast.Attribute)
        and n.func.value.attr == "auth"
    ]
    if len(calls) != 1:
        return None
    call = calls[0]
    node: ast.AST = call
    if isinstance(up.get(node), ast.Await):
        node = up[node]
    if _none_test(node, up):
        return _token_check(f)
    target = up.get(node)
    if isinstance(target, ast.Assign) and len(target.targets) == 1:
        name = target.targets[0]
    elif isinstance(target, ast.NamedExpr):
        name = target.target
    else:
        return None
    if not isinstance(name, ast.Name):
        return None
    scope = _enclosing(call, up)
    if scope is None:
        return None
    stores = [
        n for n in ast.walk(scope)
        if isinstance(n, ast.Name) and n.id == name.id and isinstance(n.ctx, ast.Store)
    ]  # fmt: skip
    if len(stores) != 1:
        return None
    for n in ast.walk(scope):
        if not (isinstance(n, ast.Name) and n.id == name.id and isinstance(n.ctx, ast.Load)):
            continue
        p = up.get(n)
        if _none_test(n, up):
            continue
        if isinstance(p, ast.Attribute) and p.value is n and p.attr in _CHECK_ATTRS:
            continue
        return None
    return _token_check(f)


def _token_check(f: Finding) -> Finding:
    return dataclasses.replace(
        f,
        rule_id=CHECK_RULE,
        title="Checks login tokens sent to it",
        severity=Severity.LOW,
        message=(
            "Checks whether a login token or a signed link someone sent to it is "
            "valid, and whose it is, the way Home Assistant's own login check does. Only "
            "that is used: the token itself and the key that signs it aren't read."
        ),
    )


# --- (0.15.1) a webhook that asks for a key ----------------------------------------------

WEBHOOK_RULE = "ha-webhook-remote"
KEYED_RULE = "ha-webhook-keyed"
FIXED_RULE = "ha-webhook-fixed-id"
# a header or query field whose name says it carries a key
_KEY_NAME = re.compile(r"auth|token|signature|secret|key|password|hmac", re.I)
_KEY_CALLS = frozenset({"compare_digest", "async_validate_access_token"})


def _handler(call: ast.Call, tree: ast.Module) -> ast.AST | None:
    """The function `webhook.async_register` is given, when it's defined in the same file
    under a name only one function has."""
    node = next((k.value for k in call.keywords if k.arg == "handler"), None)
    if node is None and len(call.args) > 4:
        node = call.args[4]
    if isinstance(node, ast.Name):
        name = node.id
    elif isinstance(node, ast.Attribute):
        name = node.attr  # self._handle: a method of a class in this file
    else:
        return None
    defs = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == name
    ]  # fmt: skip
    return defs[0] if len(defs) == 1 else None


_NO_NAMES: frozenset[str] = frozenset()
_REQUEST_PARAMS = frozenset({"request", "req"})


def _field(node: ast.AST) -> tuple[ast.expr, ast.expr] | None:
    """(owner, key) of `owner[key]` or `owner.get(key, …)`."""
    if isinstance(node, ast.Subscript):
        return node.value, node.slice
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get" and node.args):  # fmt: skip
        return node.func.value, node.args[0]
    return None


def _request_names(fn: ast.AST) -> set[str]:
    """The handler's request parameter: `request`/`req`, or the last positional one of a
    webhook handler (hass, webhook_id, request)."""
    if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
        return set(_REQUEST_PARAMS)
    args = [a.arg for a in fn.args.args]
    out = {a for a in args if a in _REQUEST_PARAMS}
    if len(args) >= 3 and args[-2] == "webhook_id":
        out.add(args[-1])
    return out or set(_REQUEST_PARAMS)


def _reads_body(node: ast.expr, req: set[str] | frozenset[str]) -> bool:
    """`await request.json()` / `.post()` / `.text()` / `.read()`, or `json.loads(…)` or
    `dict(…)` of one."""
    if isinstance(node, ast.Await):
        node = node.value
    if (
        isinstance(node, ast.Call)
        and _dotted(node.func) in ("json.loads", "dict", "orjson.loads")
        and node.args
    ):
        return _reads_body(node.args[0], req)
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("json", "post", "text", "read")
            and _dotted(node.func.value) in req)  # fmt: skip


def _body_base(
    node: ast.expr, body: frozenset[str] | set[str], req: frozenset[str] | set[str]
) -> bool:
    """`data`, `data["a"]`, `data.get("a")`… down to a body name or a body read."""
    while (got := _field(node)) is not None:
        node = got[0]
    return (isinstance(node, ast.Name) and node.id in body) or _reads_body(node, req)


def _body_names(fn: ast.AST) -> frozenset[str]:
    """(0.15.1) Names holding the request's body or a part of it: `data = await
    request.json()`, then `payload = data["payload"]` and so on (three steps)."""
    req = _request_names(fn)
    out: set[str] = set()
    assigns = [n for n in ast.walk(fn) if isinstance(n, ast.Assign) and len(n.targets) == 1
               and isinstance(n.targets[0], ast.Name)]  # fmt: skip
    for _ in range(3):
        for a in assigns:
            v = a.value
            got = _field(v)
            if _reads_body(v, req) or (got is not None and _body_base(got[0], out, req)):
                out.add(a.targets[0].id)  # type: ignore[union-attr]
    return frozenset(out)


def _key_field(node: ast.AST, rel: str, res: Resolver, body: frozenset[str] = _NO_NAMES) -> bool:
    """`request.headers[...]`, `request.headers.get(...)`, `request.query.get(...)` with a
    name that says it's a key; (0.15.1) or a field of the request's body (`body`, from
    _body_names) with such a name at any depth: `data["token"]`,
    `data.get("auth", {}).get("key")`, `(await request.json())["key"]`."""
    got = _field(node)
    if got is None:
        return False
    owner, arg = got
    if isinstance(owner, ast.Attribute) and owner.attr in ("headers", "query"):
        name = res.value(rel, arg) if isinstance(arg, ast.expr) else None
        return bool(name and _KEY_NAME.search(name))
    if not _body_base(owner, body, _REQUEST_PARAMS):
        return False
    keys = [arg]
    while (inner := _field(owner)) is not None:
        owner, k = inner
        keys.append(k)
    names = [res.value(rel, k) for k in keys if isinstance(k, ast.expr)]
    return any(n and _KEY_NAME.search(n) for n in names)


def _direct_key_check(
    node: ast.AST, rel: str, res: Resolver, body: frozenset[str] = _NO_NAMES
) -> bool:
    if isinstance(node, ast.Call):
        fn = node.func
        attr = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        base = getattr(fn.value, "id", "") if isinstance(fn, ast.Attribute) else ""
        return (attr in _KEY_CALLS or (base == "hmac" and attr in ("new", "digest"))
                or (base == "jwt" and attr == "decode"))  # fmt: skip
    if isinstance(node, ast.Compare) and all(isinstance(o, ast.Eq | ast.NotEq) for o in node.ops):
        return any(_key_field(n, rel, res, body) for side in (node.left, *node.comparators)
                   for n in ast.walk(side))  # fmt: skip
    return False


def _helper(call: ast.Call, rel: str, res: Resolver) -> tuple[str, ast.AST] | None:
    """A function the handler calls, defined in this file or imported from the
    integration's own modules, under a name only one function there has."""
    fn = call.func
    if isinstance(fn, ast.Name):
        name = fn.id
    elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in (
        "self", "cls"
    ):  # fmt: skip
        name = fn.attr
    else:
        return None
    where, orig = rel, name
    if isinstance(fn, ast.Name) and name in res.imports(rel):
        mod, orig = res.imports(rel)[name]
        level = len(mod) - len(mod.lstrip("."))
        found = res._module_file(rel, level, mod.lstrip(".") or None)
        if found is None:
            return None
        where = found
    tree = res.tree(where)
    if tree is None:
        return None
    defs = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and n.name == orig
    ]  # fmt: skip
    return (where, defs[0]) if len(defs) == 1 else None


def _is_key_check(node: ast.AST, rel: str, res: Resolver, body: frozenset[str] = _NO_NAMES) -> bool:
    """A key check in the handler itself, or a call to a helper that has one (one level:
    `verify_signature(...)`, `self._check_key(...)`)."""
    if _direct_key_check(node, rel, res, body):
        return True
    if isinstance(node, ast.Call) and (h := _helper(node, rel, res)) is not None:
        where, fn = h
        inner = _body_names(fn)
        return any(_direct_key_check(n, where, res, inner) for n in ast.walk(fn))
    return False


def _guards(check: ast.AST, fn: ast.AST, up: dict[ast.AST, ast.AST]) -> list[ast.expr]:
    """What has to be true for the check to run: the tests of the `if`s it sits under, and
    what comes before it in an `a and check` test."""
    out: list[ast.expr] = []
    node: ast.AST = check
    while node is not fn and node in up:
        parent = up[node]
        if isinstance(parent, ast.If) and node is not parent.test:
            out.append(parent.test)
        if isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.And):
            i = next(i for i, v in enumerate(parent.values) if v is node)
            out.extend(parent.values[:i])
        node = parent
    return out


def _register_call(f: Finding, tree: ast.Module) -> ast.Call | None:
    calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call) and n.lineno == f.line
        and isinstance(n.func, ast.Attribute | ast.Name)
        and (n.func.attr if isinstance(n.func, ast.Attribute) else n.func.id).endswith(
            "async_register")
    ]  # fmt: skip
    return calls[0] if len(calls) == 1 else None


def webhook_fixed_id(f: Finding, res: Resolver) -> str | None:
    """The webhook's address when the code spells it out (a string, a constant, or an
    f-string of those): anyone who reads the code has it (his call 2026-11-28: "treated the
    same as a public website with no auth ... a leaked credential")."""
    if f.rule_id != WEBHOOK_RULE or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None or (call := _register_call(f, tree)) is None:
        return None
    node = next((k.value for k in call.keywords if k.arg == "webhook_id"), None)
    if node is None and len(call.args) > 3:
        node = call.args[3]
    if node is None:
        return None
    value = res.value(f.file, node)
    return value or None


def webhook_key(f: Finding, res: Resolver) -> str | None:
    """How the handler of an internet webhook checks a key: "always", "when set" (only
    when a key is set: `if key:`, `if key and not check(...)`), "some requests" (under any
    other condition), or None (no check Barkley recognizes, or the handler can't be
    found)."""
    if f.rule_id != WEBHOOK_RULE or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None or (call := _register_call(f, tree)) is None:
        return None
    if (fn := _handler(call, tree)) is None:
        return None
    up = parents(tree)
    body = _body_names(fn)
    checks = [n for n in ast.walk(fn) if _is_key_check(n, f.file, res, body)]
    if not checks:
        return None
    best = "some requests"
    for c in checks:
        guards = _guards(c, fn, up)
        if not guards:
            return "always"
        if all(_only_set(g) for g in guards):
            best = "when set"
    return best


# (0.15.1, his rule 2026-11-29) a key written in the code is a leaked credential, like an
# address written in the code. Shorter strings, or ones with a space, are a format word
# ("Bearer", "sha256=") rather than a key.
_MIN_KEY = 8
_NOT_KEY = re.compile(r"^(?:Bearer|Basic|Token|sha1=|sha256=|sha512=)", re.I)


def _class_literal(cls: ast.ClassDef | None, rel: str, name: str, res: Resolver) -> str | None:
    """`self.X` / `cls.X`: the literal the class that holds the check gives X in its body,
    when none of its methods assigns `self.X` (a key read from the config entry in
    __init__ is not in the code)."""
    if cls is None:
        return None
    found = [
        st.value for st in cls.body
        if isinstance(st, ast.Assign | ast.AnnAssign) and st.value is not None
        and any(isinstance(t, ast.Name) and t.id == name
                for t in (st.targets if isinstance(st, ast.Assign) else [st.target]))
    ]  # fmt: skip
    for n in ast.walk(cls):
        if isinstance(n, ast.Assign | ast.AnnAssign | ast.AugAssign):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            if any(isinstance(t, ast.Attribute) and t.attr == name
                   and _dotted(t.value) in ("self", "cls") for t in targets):  # fmt: skip
                return None
    return _literal(found[0], rel, res) if len(found) == 1 else None


def _literal(
    node: ast.expr | None, rel: str, res: Resolver, depth: int = 0, cls: ast.ClassDef | None = None
) -> str | None:
    """The text an expression always is, when the code spells it out: a string or bytes
    literal, a module or class constant holding one, `"…".encode()` or `b"…".decode()`.
    None for anything read while the app runs (the config entry, options, secrets, the
    environment)."""
    if node is None or depth > 3:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value.decode("latin-1")
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("encode", "decode")
    ):
        return _literal(node.func.value, rel, res, depth + 1, cls)
    if isinstance(node, ast.Call) and _dotted(node.func) in ("bytes", "str") and node.args:
        return _literal(node.args[0], rel, res, depth + 1, cls)
    if isinstance(node, ast.Attribute) and _dotted(node.value) in ("self", "cls"):
        return _class_literal(cls, rel, node.attr, res)
    return res.value(rel, node)


def _secret(text: str | None) -> bool:
    return (
        bool(text)
        and len(text) >= _MIN_KEY
        and not any(c.isspace() for c in text)
        and not _NOT_KEY.match(text)
    )  # type: ignore[arg-type]


def _check_in_code(
    node: ast.AST,
    rel: str,
    res: Resolver,
    cls: ast.ClassDef | None = None,
    body: frozenset[str] = _NO_NAMES,
) -> bool:
    """A key check whose expected value is written in the code: compare_digest(x, "…"),
    `request.headers[...] == "…"`, hmac.new(b"…", …), jwt.decode(token, "…", …)."""
    if isinstance(node, ast.Call):
        fn = node.func
        attr = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        base = getattr(fn.value, "id", "") if isinstance(fn, ast.Attribute) else ""
        if attr == "compare_digest":
            return any(_secret(_literal(a, rel, res, 0, cls)) for a in node.args[:2])
        if base == "hmac" and attr in ("new", "digest"):
            key = node.args[0] if node.args else next(
                (k.value for k in node.keywords if k.arg == "key"), None)  # fmt: skip
            return _secret(_literal(key, rel, res, 0, cls))
        if base == "jwt" and attr == "decode":
            key = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "key"), None)  # fmt: skip
            return _secret(_literal(key, rel, res, 0, cls))
        return False
    if isinstance(node, ast.Compare) and all(isinstance(o, ast.Eq | ast.NotEq) for o in node.ops):
        sides = [node.left, *node.comparators]
        if not any(_key_field(n, rel, res, body) for side in sides for n in ast.walk(side)):
            return False
        return any(_secret(_literal(side, rel, res, 0, cls)) for side in sides)
    return False


def _owner(fn: ast.AST, up: dict[ast.AST, ast.AST]) -> ast.ClassDef | None:
    """The class a method is defined in, if any."""
    parent = up.get(fn)
    return parent if isinstance(parent, ast.ClassDef) else None


def _from_hmac(node: ast.expr) -> bool:
    """`hmac.new(…)`, or `.hexdigest()` / `.digest()` of one."""
    while (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("hexdigest", "digest")
    ):
        node = node.func.value
    return isinstance(node, ast.Call) and _dotted(node.func) in ("hmac.new", "hmac.digest")


def _mac_names(fn: ast.AST) -> set[str]:
    return {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and _from_hmac(n.value)
            for t in n.targets if isinstance(t, ast.Name)}  # fmt: skip


def _compares_mac(check: ast.AST, macs: set[str]) -> bool:
    if not (isinstance(check, ast.Call) and _dotted(check.func).endswith("compare_digest")):
        return False
    return any((isinstance(a, ast.Name) and a.id in macs) or _from_hmac(a)
               for a in check.args[:2])  # fmt: skip


def webhook_key_in_code(f: Finding, res: Resolver) -> bool:
    """(0.15.1, his rule 2026-11-29) Whether every check that always runs compares against
    a key written in the code, in the handler or in a helper it calls (one level). Then
    the key is as public as the code: a leaked credential."""
    if f.rule_id != WEBHOOK_RULE or not f.file or not f.line:
        return False
    tree = res.tree(f.file)
    if tree is None or (call := _register_call(f, tree)) is None:
        return False
    if (fn := _handler(call, tree)) is None:
        return False
    up = parents(tree)
    body = _body_names(fn)
    always = [
        n for n in ast.walk(fn) if _is_key_check(n, f.file, res, body) and not _guards(n, fn, up)
    ]
    # compare_digest(mac, sent) where mac comes from hmac.new(key, …): the hmac call is
    # where the key is, so that comparison says nothing about it
    macs = _mac_names(fn)
    always = [c for c in always if not _compares_mac(c, macs)]
    if not always:
        return False
    owner = _owner(fn, up)
    for c in always:
        if _check_in_code(c, f.file, res, owner, body):
            continue
        if isinstance(c, ast.Call) and (h := _helper(c, f.file, res)) is not None:
            where, helper = h
            htree = res.tree(where)
            hcls = _owner(helper, parents(htree)) if htree is not None else None
            inner = _body_names(helper)
            checks = [n for n in ast.walk(helper) if _direct_key_check(n, where, res, inner)]
            if checks and all(_check_in_code(n, where, res, hcls, inner) for n in checks):
                continue
        return False
    return True


def _only_set(test: ast.expr) -> bool:
    """`if key:`, `if data["key"]:`, `if cfg.get("key"):`, `if self.key:`: is a key set."""
    if isinstance(test, ast.Name | ast.Attribute | ast.Subscript):
        return True
    return (isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute)
            and test.func.attr == "get")  # fmt: skip


def keyed_webhook(
    f: Finding, how: str | None, fixed: str | None = None, key_in_code: bool = False
) -> Finding:
    """`how` from webhook_key(): "always" becomes ha-webhook-keyed (a key protects it even
    when its address is in the code), unless that key is written in the code
    (`key_in_code`, webhook_key_in_code): then it's ha-webhook-fixed-id, a leaked
    credential. Otherwise an address spelled out in the code (`fixed`) becomes
    ha-webhook-fixed-id; a key checked only when one is set, or on some requests, is said
    in the message."""
    if how == "always" and key_in_code:
        return dataclasses.replace(
            f,
            rule_id=FIXED_RULE,
            title="Webhook key is in its code",
            severity=Severity.MEDIUM,
            message=(
                "Has a webhook that can be reached from the internet. It checks a key, but "
                "the key is written in its code, so anyone who reads the code has it, like a "
                "leaked password."
            ),
        )
    if how == "always":
        return dataclasses.replace(
            f,
            rule_id=KEYED_RULE,
            title="Accepts messages from the internet with a key",
            message=(
                "Has a webhook that can be reached from the internet. It needs a key, so "
                "the link alone isn't enough."
            ),
        )
    notes = {"when set": " It only checks a key if you set one.",
             "some requests": " It only checks a key some of the time."}  # fmt: skip
    words = notes.get(how or "", "")
    if fixed is not None:
        return dataclasses.replace(
            f,
            rule_id=FIXED_RULE,
            title="Webhook address is in its code",
            severity=Severity.MEDIUM,
            message=(
                "Has a webhook that can be reached from the internet, and its address is "
                "written in its code. Anyone who reads the code can use it, like a leaked "
                "password." + words
            ),
        )
    return dataclasses.replace(f, message=f"{f.message}{words}")


# --- (0.15.1, #44) a login-free view that only serves the app's own files ------------------

VIEW_RULE = "ha-unauth-view"
STATIC_RULE = "ha-unauth-static"
_SERVE_METHODS = frozenset({"get", "head"})
_ALL_METHODS = _SERVE_METHODS | {"post", "put", "patch", "delete", "options"}
_NOT_FOUND = re.compile(r"(?:^|\.)HTTP(?:NotFound|Forbidden|BadRequest|Gone)$")
_WRITE_ATTRS = frozenset({"write_text", "write_bytes", "symlink_to", "hardlink_to", "rename",
                          "replace", "touch", "link_to"})  # fmt: skip
_WRITE_CALLS = frozenset({"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree",
                          "shutil.move", "os.rename", "os.replace", "os.symlink", "os.link",
                          "copy", "copy2", "copyfile", "copytree", "move", "symlink"})  # fmt: skip
_PLAIN_PART = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")


def _assigned(body: list[ast.stmt]) -> dict[str, list[ast.expr]]:
    """Every value each plain name is given in `body` (not inside nested functions)."""
    out: dict[str, list[ast.expr]] = {}
    for node in body:
        for sub in (
            ast.walk(node) if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else ()
        ):
            if isinstance(sub, ast.Assign):
                for t in sub.targets:
                    if isinstance(t, ast.Name):
                        out.setdefault(t.id, []).append(sub.value)
            elif isinstance(sub, ast.AnnAssign | ast.AugAssign) and isinstance(
                sub.target, ast.Name
            ):
                out.setdefault(sub.target.id, []).append(sub.value or sub.target)
    return out


def _one(names: dict[str, list[ast.expr]], name: str) -> ast.expr | None:
    values = names.get(name) or []
    return values[0] if len(values) == 1 else None


def _package_dir(
    node: ast.expr, here: Path, consts: dict[str, list[ast.expr]], depth: int = 0
) -> Path | None:
    """A folder written in the code as a fixed place next to this file: `Path(__file__).parent`
    (or `.resolve().parent`, `os.path.dirname(__file__)`) and plain names after it, or a
    module constant holding one. None for anything else (a setting, hass.config.path…)."""
    if depth > 4:
        return None
    if isinstance(node, ast.Name):
        v = _one(consts, node.id)
        return _package_dir(v, here, consts, depth + 1) if v is not None else None
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        inner = node.value
        if isinstance(inner, ast.Call) and _dotted(inner.func).endswith("resolve"):
            inner = inner.func.value if isinstance(inner.func, ast.Attribute) else inner
        if (
            isinstance(inner, ast.Call)
            and _dotted(inner.func) in ("Path", "pathlib.Path")
            and len(inner.args) == 1
            and _dotted(inner.args[0]) == "__file__"
        ):
            return here
        up = _package_dir(node.value, here, consts, depth + 1)
        return None if up is None else up.parent
    if (
        isinstance(node, ast.Call)
        and _dotted(node.func) in ("os.path.dirname", "dirname")
        and len(node.args) == 1
        and _dotted(node.args[0]) == "__file__"
    ):
        return here
    if (
        isinstance(node, ast.Call)
        and _dotted(node.func) in ("Path", "pathlib.Path")
        and len(node.args) == 1
        and not isinstance(node.args[0], ast.Constant)
    ):
        return _package_dir(node.args[0], here, consts, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        base = _package_dir(node.left, here, consts, depth + 1)
        part = node.right
        if base is not None and isinstance(part, ast.Constant) and isinstance(part.value, str):
            return _joined_plain(base, [part.value])
        return None
    if isinstance(node, ast.Call) and _dotted(node.func) in ("os.path.join", "join") and node.args:
        base = _package_dir(node.args[0], here, consts, depth + 1)
        rest = node.args[1:]
        if base is not None and all(isinstance(a, ast.Constant) and isinstance(a.value, str)
                                    for a in rest):  # fmt: skip
            return _joined_plain(base, [a.value for a in rest])  # type: ignore[attr-defined]
    return None


def _joined_plain(base: Path, parts: list[str]) -> Path | None:
    out = base
    for p in parts:
        for seg in p.split("/"):
            if not _PLAIN_PART.fullmatch(seg) or seg in (".", ".."):
                return None
            out = out / seg
    return out


_Names = dict[str, list[ast.expr]]


def _served(
    node: ast.expr, here: Path, local: _Names, consts: _Names, params: set[str]
) -> tuple[Path, str, str] | None:
    """(folder, the parameter, the name holding the path) for `FOLDER / param`,
    `os.path.join(FOLDER, param)` or `FOLDER.joinpath(param)`, directly or in one name."""
    holder = ""
    if isinstance(node, ast.Name) and node.id not in params:
        holder = node.id
        v = _one(local, node.id)
        if v is None:
            return None
        node = v
    folder = param = None
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Div)
        and isinstance(node.right, ast.Name)
    ):
        folder, param = node.left, node.right.id
    elif (
        isinstance(node, ast.Call)
        and len(node.args) == 2
        and isinstance(node.args[1], ast.Name)
        and _dotted(node.func) in ("os.path.join", "join")
    ):
        folder, param = node.args[0], node.args[1].id
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "joinpath"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Name)
    ):
        folder, param = node.func.value, node.args[0].id
    if folder is None or param not in params:
        return None
    where = _package_dir(folder, here, {**consts, **local})
    return (where, param, holder) if where is not None else None


def _stops(body: list[ast.stmt]) -> bool:
    """The branch ends the request: its last statement returns or raises."""
    return bool(body) and isinstance(body[-1], ast.Return | ast.Raise)


def _guard(test: ast.expr, param: str, holder: str) -> bool:
    """A test that refuses a name leaving the folder: `Path(p).name != p`,
    `os.path.basename(p) != p`, `path.parent != FOLDER`, `not path.is_relative_to(…)`."""
    for node in ast.walk(test):
        if (
            isinstance(node, ast.Compare)
            and len(node.ops) == 1
            and isinstance(node.ops[0], ast.NotEq)
        ):
            sides = [node.left, node.comparators[0]]
            names = {s.id for s in sides if isinstance(s, ast.Name)}
            for s in sides:
                if (
                    isinstance(s, ast.Attribute)
                    and s.attr == "name"
                    and isinstance(s.value, ast.Call)
                    and _dotted(s.value.func) in ("Path", "pathlib.Path", "PurePath")
                    and s.value.args
                    and _dotted(s.value.args[0]) == param
                    and param in names
                ):
                    return True
                if (
                    isinstance(s, ast.Call)
                    and _dotted(s.func) in ("os.path.basename", "basename")
                    and s.args
                    and _dotted(s.args[0]) == param
                    and param in names
                ):
                    return True
                if (
                    holder
                    and isinstance(s, ast.Attribute)
                    and s.attr == "parent"
                    and _dotted(s.value) == holder
                ):
                    return True
        if (
            holder
            and isinstance(node, ast.UnaryOp)
            and isinstance(node.op, ast.Not)
            and isinstance(node.operand, ast.Call)
            and isinstance(node.operand.func, ast.Attribute)
            and node.operand.func.attr == "is_relative_to"
            and holder in _dotted(node.operand.func)
        ):
            return True
    return False


def _not_found(node: ast.expr | None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if _NOT_FOUND.search(_dotted(node.func)):
        return True
    return _dotted(node.func).endswith("Response") and any(
        k.arg == "status" and isinstance(k.value, ast.Constant) and k.value.value in (403, 404)
        for k in node.keywords
    )


def _handler_serves(fn: ast.AsyncFunctionDef | ast.FunctionDef, here: Path,
                    consts: dict[str, list[ast.expr]]) -> Path | None:  # fmt: skip
    """The folder a handler serves from, when every return is a FileResponse of
    FOLDER / <its URL parameter> or a not-found, and a guard before it stops any name that
    would leave the folder. None otherwise."""
    params = {a.arg for a in fn.args.args[2:]} | {a.arg for a in fn.args.kwonlyargs}
    local = _assigned(fn.body)
    if any(isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda)
           for n in ast.walk(fn) if n is not fn):  # fmt: skip
        return None
    folders: set[Path] = set()
    served: list[tuple[int, str, str]] = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Return):
            continue
        if _not_found(node.value):
            continue
        v = node.value
        if isinstance(v, ast.Name):  # response = web.FileResponse(…); headers set; return it
            v = _one(local, v.id)
        if not (isinstance(v, ast.Call) and _dotted(v.func).endswith("FileResponse")):
            return None
        arg = _arg(v, 0, "path")
        if (
            isinstance(arg, ast.Call)
            and _dotted(arg.func) in ("str", "os.fspath")
            and len(arg.args) == 1
        ):
            arg = arg.args[0]  # str(path) is the same path
        got = _served(arg, here, local, consts, params) if arg is not None else None
        if got is None:
            return None
        folders.add(got[0])
        served.append((node.lineno, got[1], got[2]))
    if len(folders) != 1 or not served:
        return None
    for line, param, holder in served:
        ok = any(
            isinstance(n, ast.If) and n.lineno < line and _stops(n.body)
            and _guard(n.test, param, holder)
            for n in ast.walk(fn)
        )  # fmt: skip
        if not ok:
            return None
    return folders.pop()


def _mentions(node: ast.AST, names: set[str], words: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in names:
            return True
        if (
            isinstance(sub, ast.Constant)
            and isinstance(sub.value, str)
            and any(w in sub.value for w in words)
        ):
            return True
    return False


_OPEN_CALLS = frozenset({"open", "io.open", "aiofiles.open", "os.open", "codecs.open"})


def _arg(call: ast.Call, i: int, kw: str) -> ast.expr | None:
    if len(call.args) > i:
        return call.args[i]
    return next((k.value for k in call.keywords if k.arg == kw), None)


def _may_write(mode: ast.expr | None, how: str) -> bool:
    """Whether an open() may write: any mode but a plain read one. `os.open` takes flags."""
    if how == "os.open":
        return not (mode is not None and _dotted(mode) in ("os.O_RDONLY", "O_RDONLY"))
    if mode is None:
        return False
    return not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                and set(mode.value) <= set("rbt"))  # fmt: skip


def _writes_into(res: Resolver, names: set[str], words: set[str]) -> bool:
    """Whether any of the integration's code writes, copies, moves or links a file whose
    path mentions the served folder: its constant, `__file__`, or the folder's name. A
    write whose path is a name given such a value in the same function counts too."""
    files = sorted(p for p in res.root.rglob("*.py") if p.is_file())[:500]
    for p in files:
        tree = res.tree(str(p.relative_to(res.root)))
        if tree is None:
            continue
        for fn in [tree, *(n for n in ast.walk(tree)
                           if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef))]:  # fmt: skip
            local = _assigned(fn.body)
            seeds = names | {"__file__"}
            tainted = set(names) | {
                k for k, vs in local.items() if any(_mentions(v, seeds, words) for v in vs)
            }
            for node in ast.walk(fn):
                targets: list[ast.AST] = []
                if isinstance(node, ast.Attribute) and node.attr in _WRITE_ATTRS:
                    targets.append(node.value)
                elif isinstance(node, ast.Call):
                    name = _dotted(node.func)
                    if name in _WRITE_CALLS:
                        targets.extend(node.args)
                    elif name in _OPEN_CALLS and node.args:
                        if _may_write(_arg(node, 1, "mode"), name):
                            targets.append(node.args[0])
                    elif (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "open"
                        and _may_write(_arg(node, 0, "mode"), "path.open")
                    ):
                        targets.append(node.func.value)
                if any(_mentions(t, tainted | {"__file__"}, words) for t in targets):
                    return True
    return False


def static_view(f: Finding, res: Resolver, skipped_links: list[str]) -> Finding | None:
    """(0.15.1, #44) An `ha-unauth-view` that only serves the app's own files becomes
    `ha-unauth-static` (info, never counted in Exposure). All of these must hold, or the
    finding stays as it is:
    - the view answers GET (and HEAD) only, and every answer is a FileResponse of
      FOLDER / <a URL parameter>, or a not-found;
    - FOLDER is a fixed place inside the integration, worked out from `__file__` in the
      code (never a setting or Home Assistant's config folder);
    - before it serves, the handler stops a name that would leave the folder;
    - nothing in the integration writes, copies, moves or links a file into that folder
      (a secret copied there would be served without a login);
    - the repository had no symbolic link in that folder (Barkley skips links when it
      unpacks a repo, but Home Assistant would follow one)."""
    if f.rule_id != VIEW_RULE or not f.file or not f.line:
        return None
    tree = res.tree(f.file)
    if tree is None:
        return None
    cls = next((n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                and (n.lineno == f.line or any(d.lineno == f.line for d in n.decorator_list))),
               None)  # fmt: skip
    if cls is None:
        return None
    methods = [n for n in cls.body if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
               and n.name in _ALL_METHODS]  # fmt: skip
    if not methods or any(m.name not in _SERVE_METHODS for m in methods):
        return None
    here = (res.root / f.file).resolve().parent
    consts = _assigned([*tree.body, *cls.body])
    found = {_handler_serves(m, here, consts) for m in methods}
    folder = found.pop() if len(found) == 1 else None
    if folder is None:
        return None
    try:
        folder.resolve().relative_to(res.root)
    except ValueError:
        return None
    for link in skipped_links:
        if Path(os.path.realpath(link)).is_relative_to(folder.resolve()):
            return None
    names = {
        k for k, vs in consts.items() if any(_package_dir(v, here, consts) == folder for v in vs)
    }
    if _writes_into(res, names, {folder.name}):
        return None
    rel = folder.resolve().relative_to(res.root)
    return dataclasses.replace(
        f,
        rule_id=STATIC_RULE,
        title="Serves its own files without a login",
        severity=Severity.INFO,
        message=(
            f"A page that opens without logging in to Home Assistant, but only hands out the "
            f"files in its own folder ({rel}/), the same files that come with the integration. It "
            "refuses any name that would leave that folder, and nothing in the integration writes "
            "into it. Browsers load a dashboard card's or panel's code without the login, "
            "which is why integrations do this."
        ),
    )
