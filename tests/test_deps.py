"""Dependency analysis: unit tests with mocked uv / OSV / PyPI output."""

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sniff_test.analyzers import osv, pypi_meta, python_deps
from sniff_test.deps import ha_env, reqs
from sniff_test.deps.ha_env import HAEnv
from sniff_test.deps.uv import parse_pylock
from sniff_test.models import AnalyzerState, Severity, Tag, Target, TargetKind

# --- requirement parsing ------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "name", "pinned"),
    [
        ("requests==2.31.0", "requests", "2.31.0"),
        ("Py_Foo.Bar>=1.0,<2", "py-foo-bar", None),
        ("aiohttp[speedups]==3.9.1", "aiohttp", "3.9.1"),
        ('pyserial==3.5; python_version >= "3.8"', "pyserial", "3.5"),
        ("dictor>=0.1.12,<0.2", "dictor", None),
        ("wrapt", "wrapt", None),
    ],
)
def test_plain_requirements(raw, name, pinned):
    r = reqs.parse(raw)
    assert (r.kind, r.name, r.pinned) == (reqs.ReqKind.PLAIN, name, pinned)


@pytest.mark.parametrize(
    "raw",
    [
        "git+https://github.com/x/y.git@main#egg=y",
        "foo @ https://example.invalid/foo-1.0.tar.gz",
        "foo@git+https://example.invalid/foo",
        "file:///tmp/foo",
        "./vendor/foo",
        "https://example.invalid/foo.whl",
    ],
)
def test_url_requirements(raw):
    assert reqs.parse(raw).kind is reqs.ReqKind.URL


@pytest.mark.parametrize(
    "raw",
    [
        "-e git+https://example.invalid/x",
        "--index-url=https://evil.invalid/simple",
        "-r /etc/passwd",
        "requests==2.31.0\n--extra-index-url https://evil.invalid",
        "requests===",
        42,
        None,
    ],
)
def test_option_like_or_malformed_requirements_are_invalid(raw):
    assert reqs.parse(raw).kind is reqs.ReqKind.INVALID


def test_constraint_names():
    text = "# c\n-c other.txt\naiohttp==3.14.5\nurllib3>=2.0\npycrypto==1000000000.0.0 # ban\n"
    assert reqs.constraint_names(text) == {
        "aiohttp": "3.14.5",
        "urllib3": None,
        "pycrypto": "1000000000.0.0",
    }


# --- typosquats (offline) ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("reqeusts", "requests"),
        ("urlib3", "urllib3"),
        ("colourama", "colorama"),
        ("pythondateutil", "python-dateutil"),
        ("python-dateutill", "python-dateutil"),
    ],
)
def test_typosquat_detected(name, target):
    assert pypi_meta.typosquat_target(name) == target


@pytest.mark.parametrize("name", ["requests", "urllib3", "aiohttp", "pyyaml", "alexapy"])
def test_popular_or_unrelated_names_are_not_typosquats(name):
    assert pypi_meta.typosquat_target(name) is None


def test_ha_known_names_are_never_typosquats():
    # pysml is a real HA library one edit from pyaml (in the top-1000 list)
    assert pypi_meta.typosquat_target("pysml", known=frozenset({"pysml"})) is None


def test_ha_constraint_names_are_squat_targets():
    assert pypi_meta.typosquat_target("hass-nabucasaa", extra_targets=("hass-nabucasa",)) == (
        "hass-nabucasa"
    )


# --- fake HA env --------------------------------------------------------------------------


def _env(tmp_path: Path, shipped=frozenset(), constraints=None) -> HAEnv:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "package_constraints.txt").write_text("aiohttp==3.14.5\n")
    env = HAEnv(
        version="2026.11.0",
        python_version="3.14.10",
        dir=tmp_path,
        constraints=constraints or {"aiohttp": "3.14.5"},
        core_names=frozenset({"aiohttp"}),
    )
    env._shipped = {"x86_64": shipped, "aarch64": shipped}
    return env


def test_ha_provided_requires_exact_version_on_every_platform(tmp_path):
    env = _env(tmp_path, shipped=frozenset({("idna", "3.20")}))
    assert env.is_ha_provided("idna", "3.20", {"x86_64", "aarch64"})
    assert not env.is_ha_provided("idna", "3.19", {"x86_64"})
    assert not env.is_ha_provided("alexapy", "1.0", {"x86_64"})
    env._shipped["aarch64"] = frozenset()
    assert not env.is_ha_provided("idna", "3.20", {"x86_64", "aarch64"})


# --- uv output handling -------------------------------------------------------------------

PYLOCK = """
lock-version = "1.0"
created-by = "uv"

[[packages]]
name = "Some_Pkg"
version = "1.2.3"
wheels = [
  { url = "https://h.invalid/some_pkg-1.2.3-cp314-musllinux_1_2_x86_64.whl", hashes = {} },
  { url = "https://h.invalid/some_pkg-1.2.3-py3-none-any.whl", hashes = { sha256 = "bb" } },
]
"""


def test_parse_pylock(tmp_path):
    p = tmp_path / "pylock.toml"
    p.write_text(PYLOCK)
    [(name, version, arts)] = parse_pylock(p)
    assert (name, version) == ("some-pkg", "1.2.3")
    assert [a.sha256 for a in arts] == [None, "bb"]
    assert arts[1].filename == "some_pkg-1.2.3-py3-none-any.whl"


@pytest.mark.parametrize(
    ("stderr", "name", "reason", "version"),
    [
        (
            "  cause: Because reqeusts was not found in the package registry and you require "
            "reqeusts==2.31.0, we can conclude that your requirements are unsatisfiable.",
            "reqeusts",
            "not_found",
            None,
        ),
        (
            "  cause: Because docopt==0.6.2 has no usable wheels and you require docopt==0.6.2, "
            "...\n\nhint: Wheels are required for `docopt` because building from source is "
            "disabled for all packages (i.e., with `--no-build`)",
            "docopt",
            "sdist_only",
            "0.6.2",
        ),
        (
            "  cause: Because you require numpy==1.21.0 and numpy==2.3.2, we can conclude ...",
            "numpy",
            "conflict",
            None,
        ),
    ],
)
def test_find_culprit(stderr, name, reason, version):
    c = python_deps.find_culprit("error: No solution found\n" + stderr)
    assert (c.name, c.reason, c.version) == (name, reason, version)


def test_find_culprit_unknown_error():
    assert python_deps.find_culprit("error: Failed to fetch: connection reset") is None


def test_static_requires_reads_pkg_info_without_running_anything(tmp_path):
    root = tmp_path / "foo-1.0"
    root.mkdir()
    (root / "PKG-INFO").write_text(
        "Metadata-Version: 2.2\nName: foo\nVersion: 1.0\nRequires-Dist: requests>=2\n"
        'Requires-Dist: pytest; extra == "test"\n\nlong description\n'
    )
    (root / "setup.py").write_text("raise SystemExit('must never run')\n")
    assert python_deps.static_requires(tmp_path) == ["requests>=2"]


def _integration(tmp_path, requirements) -> Target:
    root = tmp_path / "cc" / "x"
    root.mkdir(parents=True)
    (root / "manifest.json").write_text(json.dumps({"domain": "x", "requirements": requirements}))
    return Target(source="x", kind=TargetKind.INTEGRATION, root=root)


def test_resolver_excludes_culprit_and_resolves_the_rest(tmp_path, monkeypatch):
    calls = []

    def fake_compile(exe, req_file, out, *, excludes=None, platform, **kw):
        calls.append((platform, req_file.read_text(), excludes.read_text()))
        if "reqeusts" not in excludes.read_text():
            return subprocess.CompletedProcess(
                [], 1, "", "  cause: Because reqeusts was not found in the package registry"
            )
        out.write_text(PYLOCK)
        return subprocess.CompletedProcess([], 0, "", "")

    monkeypatch.setattr(python_deps.uv, "exe", lambda: "/bin/uv")
    monkeypatch.setattr(python_deps.uv, "compile_lock", fake_compile)
    monkeypatch.setattr(python_deps, "uv_version", lambda: "0.13.7")
    target = _integration(tmp_path, ["reqeusts==2.31.0", "some-pkg", "-e git+x"])
    ws = tmp_path / "ws"
    ws.mkdir()
    result, resolution = python_deps.run(target, ws, _env(tmp_path / "env"))
    assert result.state is AnalyzerState.OK
    assert "-e" not in calls[0][1]  # invalid lines never reach uv
    [f] = result.findings
    assert f.rule_id == "dep-unresolvable"
    assert f.platforms == {"x86_64", "aarch64"}
    [pkg] = resolution.third_party()
    assert pkg.name == "some-pkg" and pkg.platforms == {"x86_64", "aarch64"}
    assert set(resolution.lockfiles) == {"x86_64", "aarch64"}


def test_resolver_unknown_failure_marks_scan_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(python_deps.uv, "exe", lambda: "/bin/uv")
    monkeypatch.setattr(
        python_deps.uv,
        "compile_lock",
        lambda *a, **k: subprocess.CompletedProcess([], 2, "", "error: network down"),
    )
    monkeypatch.setattr(python_deps, "uv_version", lambda: "0.13.7")
    target = _integration(tmp_path, ["foo==1.0"])
    ws = tmp_path / "ws"
    ws.mkdir()
    result, _ = python_deps.run(target, ws, _env(tmp_path / "env"))
    assert result.state is AnalyzerState.ERROR


def test_resolver_without_ha_env_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(python_deps.uv, "exe", lambda: "/bin/uv")
    monkeypatch.setattr(python_deps, "uv_version", lambda: "0.13.7")
    result, resolution = python_deps.run(_integration(tmp_path, ["foo"]), tmp_path, None)
    assert result.state is AnalyzerState.SKIPPED
    assert resolution.requirements[0].name == "foo"


# --- package metadata -----------------------------------------------------------------


def test_meta_flags_url_and_option_requirements_offline():
    parsed = [reqs.parse(r) for r in ["git+https://x.invalid/y", "--index-url=https://e.invalid"]]
    result = pypi_meta.run(parsed, None, None, online=False)
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["dep-vcs-or-url-requirement"].severity is Severity.HIGH
    assert by_rule["dep-invalid-requirement"].severity is Severity.HIGH


def test_meta_very_new_package(tmp_path, monkeypatch):
    now = datetime(2026, 11, 8, tzinfo=UTC)
    uploads = {
        "fresh": now - timedelta(days=3),
        "old": now - timedelta(days=900),
    }

    def fake_get_json(url):
        name = url.split("/")[-2]
        if name == "ha-only":
            raise pypi_meta.http.NotFoundError(url)
        t = uploads[name].isoformat().replace("+00:00", "Z")
        return {"releases": {"1.0": [{"upload_time_iso_8601": t}]}}

    monkeypatch.setattr(pypi_meta.http, "get_json", fake_get_json)
    res = python_deps.Resolution(requirements=[reqs.parse("fresh"), reqs.parse("old")])
    for n in ("fresh", "old", "ha-only"):
        res.packages[(n, "1.0")] = python_deps.ResolvedPackage(n, "1.0", {"x86_64"})
    result = pypi_meta.run(res.requirements, res, _env(tmp_path), now=now)
    assert [f.rule_id for f in result.findings] == ["dep-very-new-package"]
    assert "fresh" in result.findings[0].evidence
    assert result.state is AnalyzerState.OK


# --- OSV ----------------------------------------------------------------------------------


def _pkg(name, vulns, groups, ecosystem="PyPI"):
    return osv._Pkg(name, "1.0", ecosystem, {v["id"]: v for v in vulns}, groups)


def test_osv_mal_advisory_is_critical_malware():
    p = _pkg("flatmap-stream", [{"id": "MAL-2025-20690"}], [{"ids": ["MAL-2025-20690"]}], "npm")
    [f] = osv.to_findings([p], "package-lock.json", set())
    assert f.rule_id == "dep-malicious" and f.severity is Severity.CRITICAL
    assert Tag.MALWARE in f.tags


def test_npms_empty_stand_in_for_a_removed_package_is_a_note():
    """(full Marketplace run 2026-11-22) npm replaces a removed malicious package with an
    empty "0.0.1-security" version; a real card's lockfile held one. (His decision the same
    day: an info note, with its history when Barkley can tell it.)"""
    p = osv._Pkg("acme.js", "0.0.1-security", "npm", {"MAL-1": {"id": "MAL-1"}},
                 [{"ids": ["MAL-1"]}])  # fmt: skip
    [note] = osv.to_findings([p], "package-lock.json", set())
    assert (note.rule_id, note.severity, note.tags) == ("dep-npm-standin", Severity.INFO,
                                                       frozenset())  # fmt: skip
    assert "no code" in note.message
    told = "It was added to the project's lockfile after npm emptied it on 2020-03-12."
    [note] = osv.to_findings([p], "package-lock.json", set(), standin_history=lambda n: told)
    assert note.message.endswith(told)
    p = osv._Pkg("acme.js", "0.0.2", "npm", {"MAL-1": {"id": "MAL-1"}}, [{"ids": ["MAL-1"]}])
    assert osv.to_findings([p], "package-lock.json", set())[0].rule_id == "dep-malicious"
    assert not osv.npm_standin("PyPI", "0.0.1-security")


def test_a_malicious_build_tool_is_possible_and_says_what_it_did():
    """(his decision 2026-11-22) Only used to build: it runs on the developer's machine,
    so "possible", explained with the advisory's own summary."""
    adv = {"id": "MAL-0000-0001", "summary": "Malicious code in acme-watch (npm)"}
    p = osv._Pkg("acme-watch", "1.2.9", "npm", {adv["id"]: adv}, [{"ids": [adv["id"]]}])
    [f] = osv.to_findings([p], "package-lock.json", set(), dev_only={("acme-watch", "1.2.9")},
                          os_of={("acme-watch", "1.2.9"): ["darwin"]})  # fmt: skip
    assert (f.rule_id, f.severity) == ("dep-malicious-build", Severity.HIGH)
    assert Tag.MALWARE in f.tags and Tag.POSSIBLE in f.tags
    assert "Malicious code in acme-watch (npm)." in f.message
    assert "only installs on Macs" in f.message and "update or remove" in f.message
    # a known build tool name counts too, without the dev mark
    [f] = osv.to_findings([p], "yarn.lock", set(), build_tool=lambda n: n == "acme-watch")
    assert f.rule_id == "dep-malicious-build" and "installs on" not in f.message
    # one that ships stays found
    [f] = osv.to_findings([p], "package-lock.json", set())
    assert f.rule_id == "dep-malicious" and f.severity is Severity.CRITICAL


def test_npm_os_reads_the_lockfiles_install_systems(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text('{"packages": {"": {}, "node_modules/acme-watch": {"version": "1.2.9", '
                    '"os": ["darwin"]}, "node_modules/a": {"version": "1.0.0"}}}')  # fmt: skip
    assert osv.npm_os(lock) == {("acme-watch", "1.2.9"): ["darwin"]}
    (tmp_path / "yarn.lock").write_text("x")
    assert osv.npm_os(tmp_path / "yarn.lock") == {}


def test_osv_github_malware_cwe_counts_as_malicious():
    v = {"id": "GHSA-mh6f-8j2x-4483", "database_specific": {"cwe_ids": ["CWE-506"]}}
    [f] = osv.to_findings([_pkg("event-stream", [v], [{"ids": [v["id"]]}])], None, set())
    assert f.rule_id == "dep-malicious"


def test_osv_vulns_aggregate_per_package_with_cvss_severity_and_inbound_tag():
    vulns = [
        {"id": "A", "severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]},
        {"id": "B", "severity": [{"score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}]},
    ]
    groups = [{"ids": ["A"], "max_severity": "7.5"}, {"ids": ["B"], "max_severity": "3.1"}]
    [f] = osv.to_findings([_pkg("idna", vulns, groups)], "manifest.json", set())
    assert f.rule_id == "dep-vuln" and f.severity is Severity.HIGH
    assert Tag.INBOUND in f.tags
    assert "A, B" in f.evidence


def test_osv_vulns_in_ha_provided_packages_are_dropped_but_malware_is_not():
    vuln = _pkg("aiohttp", [{"id": "X"}], [{"ids": ["X"], "max_severity": "5.0"}])
    mal = _pkg("aiohttp", [{"id": "MAL-1"}], [{"ids": ["MAL-1"]}])
    assert osv.to_findings([vuln], None, {"aiohttp"}) == []
    assert osv.to_findings([mal], None, {"aiohttp"})[0].rule_id == "dep-malicious"


def test_osv_ghsa_label_used_when_no_cvss():
    v = {"id": "G", "database_specific": {"severity": "MODERATE"}}
    [f] = osv.to_findings([_pkg("x", [v], [{"ids": ["G"], "max_severity": ""}])], None, set())
    assert f.severity is Severity.MEDIUM


def _card(tmp_path, package_json=None) -> Target:
    src = tmp_path / "src"
    src.mkdir()
    if package_json is not None:
        (src / "package.json").write_text(json.dumps(package_json))
    return Target(source="x", kind=TargetKind.PLUGIN, root=src, source_root=src)


def test_card_without_lockfile_gets_low_finding(tmp_path):
    result = osv.run_npm(_card(tmp_path, {"dependencies": {"lit": "^3"}}), tmp_path)
    assert [f.rule_id for f in result.findings] == ["dep-npm-no-lockfile"]


def test_card_without_npm_deps_is_not_applicable(tmp_path):
    assert osv.run_npm(_card(tmp_path), tmp_path).state is AnalyzerState.NOT_APPLICABLE


# --- GuardDog -------------------------------------------------------------------------------


# --- dep-vuln policy (decided 2026-11-08) ---------------------------------------------------

_CRIT = [{"id": "C", "severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]


def test_python_cve_alone_is_never_critical_but_stays_inbound():
    [f] = osv.to_findings([_pkg("x", _CRIT, [{"ids": ["C"], "max_severity": "9.8"}])], None, set())
    assert f.severity is Severity.HIGH and Tag.INBOUND in f.tags


def test_bundled_npm_cve_is_capped_at_high_without_inbound():
    # (0.14.1, user decision 2026-11-18) browser code is rated like Python packages, at
    # most high; it was capped at medium before
    p = _pkg("acme-yaml-parser", _CRIT, [{"ids": ["C"], "max_severity": "9.8"}], "npm")
    [f] = osv.to_findings([p], "package-lock.json", set(), osv.NPM_POLICY)
    assert f.severity is Severity.HIGH and Tag.INBOUND not in f.tags
    assert "listed as one of the card's run-time packages" in f.message


def test_dev_only_npm_packages_report_malware_but_not_cves():
    cve = _pkg("vite", _CRIT, [{"ids": ["C"], "max_severity": "9.8"}], "npm")
    mal = osv._Pkg("flatmap-stream", "0.1.1", "npm", {"MAL-1": {"id": "MAL-1"}}, [])
    dev = {("vite", "1.0"), ("flatmap-stream", "0.1.1")}
    found = osv.to_findings([cve, mal], "package-lock.json", set(), osv.NPM_POLICY, dev)
    # (0.15, his decision 2026-11-22) still reported: malware only used to build is
    # "possible" (it could change what ships), not "found"
    assert [(f.rule_id, f.severity) for f in found] == [("dep-malicious-build", Severity.HIGH)]


def test_npm_dev_only_from_lockfile_v3_and_v1(tmp_path):
    v3 = tmp_path / "v3" / "package-lock.json"
    v3.parent.mkdir()
    v3.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "card"},
                    "node_modules/vite": {"version": "8.0.0", "dev": True},
                    "node_modules/@babel/core": {"version": "7.0.0", "devOptional": True},
                    "node_modules/lit": {"version": "3.1.0"},
                    "node_modules/a/node_modules/semver": {"version": "7.0.0", "dev": True},
                    "node_modules/b/node_modules/semver": {"version": "7.0.0"},  # also bundled
                },
            }
        )
    )
    assert osv.npm_dev_only(v3) == {("vite", "8.0.0"), ("@babel/core", "7.0.0")}
    v1 = tmp_path / "v1" / "package-lock.json"
    v1.parent.mkdir()
    v1.write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "rollup": {
                        "version": "2.0.0",
                        "dev": True,
                        "dependencies": {"acme-watch": {"version": "2.1.0", "dev": True}},
                    },
                    "lit": {"version": "3.1.0"},
                },
            }
        )
    )
    assert osv.npm_dev_only(v1) == {("rollup", "2.0.0"), ("acme-watch", "2.1.0")}
    yarn = tmp_path / "yarn.lock"
    yarn.write_text("# yarn\n")
    assert osv.npm_dev_only(yarn) == set()


# --- HA's shipped set as of its release ---------------------------------------------------


def _pypi(*releases):
    """PyPI JSON with (version, first upload) pairs."""
    return {"releases": {v: [{"upload_time_iso_8601": t}] for v, t in releases}}


def test_newest_at_picks_the_version_current_at_ha_release():
    meta = _pypi(
        ("2026.9.29", "2026-09-29T00:45:50Z"),
        ("2026.11.7", "2026-11-06T19:53:28Z"),
        ("2026.11.9", "2026-11-09T00:39:39Z"),
        ("2026.12.0rc1", "2026-10-01T00:00:00Z"),  # pre-release: never
    )
    assert ha_env.newest_at(meta, "2026-11-04T17:32:55Z", "2026.11.9") == "2026.9.29"
    # graphql-core is capped `<3.3`: the bound is below what resolved, never a 3.3.x
    meta = _pypi(("3.2.13", "2026-10-01T00:00:00Z"), ("3.3.1", "2026-10-02T00:00:00Z"))
    assert ha_env.newest_at(meta, "2026-11-04T00:00:00Z", "3.2.14") == "3.2.13"
    assert ha_env.newest_at(meta, "2020-01-01T00:00:00Z", "3.2.14") is None


def test_yanked_files_dont_date_a_release():
    meta = {"releases": {"1.1": [{"upload_time_iso_8601": "2026-01-01T00:00:00Z", "yanked": True}]}}
    assert ha_env.newest_at(meta, "2026-11-04T00:00:00Z", "1.1") is None


def test_final_version_key():
    from sniff_test.deps.reqs import final_version_key as k

    assert k("1.0") == k("1.0.0") < k("1.0.post1") < k("1.0.1")
    assert k("2026.11.9") > k("2026.9.29") and k("4.1") > k("4.0.1")
    assert k("1!0.1") > k("99.0")
    assert k("1.0rc1") is None and k("1.0.dev0") is None and k("1.0+local") is None


def _dated_env(tmp_path, released_at="2026-11-04T17:32:55Z"):
    env = _env(tmp_path)
    for f in ("requirements.txt", "requirements_all.txt"):
        (tmp_path / f).write_text("aiohttp==3.14.5\nsome-lib==1.0\n")
    env.released_at = released_at
    return env


def test_dated_bounds_only_lower_unpinned_packages(tmp_path, monkeypatch):
    env = _dated_env(tmp_path)
    asked = []

    def get_json(url):
        asked.append(url)
        if "/regex/" in url:
            return _pypi(
                ("2026.9.29", "2026-09-29T00:00:00Z"), ("2026.11.9", "2026-11-09T00:00:00Z")
            )
        if "/idna/" in url:
            return _pypi(("3.20", "2026-01-01T00:00:00Z"))
        raise ha_env.http.NotFoundError(url)  # only on HA's wheel index

    monkeypatch.setattr(ha_env.http, "get_json", get_json)
    resolved = {"aiohttp": "3.14.5", "some-lib": "1.0", "regex": "2026.11.9", "idna": "3.20"}
    resolved["x"] = "1"
    assert ha_env._dated_bounds(env, resolved) == ["regex<=2026.9.29"]
    assert not any("aiohttp" in u or "some-lib" in u for u in asked)  # pinned: never dated
    # cached: no second round of lookups
    asked.clear()
    assert ha_env._dated_bounds(env, resolved) == ["regex<=2026.9.29"] and not asked


def test_dated_bounds_are_not_cached_when_a_lookup_fails(tmp_path, monkeypatch):
    env = _dated_env(tmp_path)

    def get_json(url):
        raise ha_env.http.HttpError("boom")

    monkeypatch.setattr(ha_env.http, "get_json", get_json)
    assert ha_env._dated_bounds(env, {"regex": "2026.11.9"}) is None
    assert not (tmp_path / "dated-bounds.txt").exists()
    env.released_at = ""  # release date unknown: undated, nothing asked
    assert ha_env._dated_bounds(env, {"regex": "2026.11.9"}) is None


def test_load_records_the_release_date_and_skips_it_on_error(tmp_path, monkeypatch):
    from sniff_test.fetch.github import GitHubError

    monkeypatch.setenv("SNIFF_TEST_CACHE", str(tmp_path))

    class G:
        fail = False

        def file_at(self, *a):
            return "x==1\n"

        def release_by_tag(self, *a):
            if self.fail:
                raise GitHubError("down")
            return {"published_at": "2026-11-04T17:32:55Z"}

    g = G()
    g.fail = True
    assert ha_env.load("2026.11.0", g).released_at == ""
    assert not (tmp_path / "ha" / "2026.11.0" / "released_at").exists()  # asks again next time
    g.fail = False
    assert ha_env.load("2026.11.0", g).released_at == "2026-11-04T17:32:55Z"


# --- bun.lock (0.7.3: a card that pins with bun was told it had no lockfile) ---------

BUN_LOCK = """{
  // bun.lock is JSONC: comments and trailing commas
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "card",
      "dependencies": { "lit": "^3.1.0", "@scope/util": "^1.0.0", },
      "devDependencies": { "vite": "^8.0.0", },
    },
  },
  "packages": {
    "lit": ["lit@3.1.0", "", { "dependencies": { "deepmerge": "^4.2.2" } }, "sha512-a"],
    "deepmerge": ["deepmerge@4.3.1", "", {}, "sha512-b"],
    "@scope/util": ["@scope/util@1.0.0", "", { "dependencies": { "semver": "^6" } }, "sha512-c"],
    "@scope/util/semver": ["semver@6.3.1", "", {}, "sha512-d"],
    "vite": ["vite@8.0.0", "", { "dependencies": { "semver": "^7", "esbuild": "^0.25" } }, "x"],
    "semver": ["semver@7.0.0", "", {}, "sha512-e"],
    "esbuild": ["esbuild@0.25.0", "", {}, "sha512-f"],
    "odd": ["odd@1.0.0", "", { "note": "a // not a comment, ]" }, "sha512-g"],
  },
}
"""


def test_jsonc_keeps_strings_and_drops_comments_and_trailing_commas():
    data = osv.jsonc_loads(BUN_LOCK)
    assert data["packages"]["odd"][2]["note"] == "a // not a comment, ]"
    assert data["workspaces"][""]["devDependencies"] == {"vite": "^8.0.0"}


def test_bun_dev_only_follows_the_graph_with_nested_keys(tmp_path):
    lock = tmp_path / "bun.lock"
    lock.write_text(BUN_LOCK)
    # semver 6.3.1 is bundled through @scope/util's nested copy; 7.0.0 only via vite.
    assert osv.npm_dev_only(lock) == {
        ("vite", "8.0.0"),
        ("semver", "7.0.0"),
        ("esbuild", "0.25.0"),
        ("odd", "1.0.0"),
    }
    lock.write_text("{ not json")
    assert osv.npm_dev_only(lock) == set()  # unreadable: everything counts as bundled


def test_bun_lock_counts_as_a_lockfile(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lit": "^3"}}))
    (tmp_path / "bun.lock").write_text(BUN_LOCK)
    target = Target(source="x", kind=TargetKind.PLUGIN, root=tmp_path, source_root=tmp_path)
    monkeypatch.setattr(osv.shutil, "which", lambda _: None)  # stop before running osv
    res = osv.run_npm(target, tmp_path)
    assert res.state is AnalyzerState.SKIPPED and not res.findings  # no "no lockfile" finding


def test_githubs_reviewed_rating_wins_over_the_reported_cvss():
    # deepmerge CVE-2026-93753 on 2026-11-10: CVSS 5.3 from the reporter, GitHub says "low"
    rec = {"id": "GHSA-gcqx-w48m-w2h4", "database_specific": {"severity": "LOW"}}
    p = osv._Pkg("deepmerge", "4.3.1", "npm", {"GHSA-gcqx-w48m-w2h4": rec},
                 [{"ids": ["GHSA-gcqx-w48m-w2h4"], "max_severity": "5.3"}])  # fmt: skip
    [f] = osv.to_findings([p], "bun.lock", set(), osv.NPM_POLICY)
    assert f.severity is Severity.LOW
    assert "(GitHub rates it low; CVSS 5.3)" in f.message
    # no GitHub rating: the CVSS decides, as before
    p.vulns = {"GHSA-gcqx-w48m-w2h4": {"id": "GHSA-gcqx-w48m-w2h4"}}
    [f] = osv.to_findings([p], "bun.lock", set(), osv.NPM_POLICY)
    assert f.severity is Severity.MEDIUM and "(max CVSS 5.3)" in f.message


def test_a_cards_build_tool_advisory_is_shown_but_not_scored():
    """(0.14.0, item 17) Exact names only: a runtime helper copied into the bundle stays
    scored, and known malware in a build tool is still critical."""
    from sniff_test.scoring import score

    v = {"id": "GHSA-0000-1111-2222", "database_specific": {"severity": "HIGH"}}
    group = [{"ids": [v["id"]], "max_severity": "8.2"}]
    pkgs = [
        _pkg("rollup", [v], group, "npm"),
        _pkg("@babel/plugin-transform-modules-systemjs", [v], group, "npm"),
        _pkg("@babel/runtime", [v], group, "npm"),
        _pkg("@rollup/plugin-commonjs", [v], group, "npm"),
        _pkg("esbuild", [{"id": "MAL-2099-1"}], [{"ids": ["MAL-2099-1"]}], "npm"),
    ]
    fs = osv.to_findings(pkgs, "yarn.lock", set(), osv.NPM_POLICY, build_tool=osv.is_build_tool)
    got = {
        (
            f.evidence.split("@", 2)[1] if f.evidence.startswith("@") else f.evidence.split("@")[0],
            f.rule_id,
            f.severity,
        )
        for f in fs
    }
    assert got == {
        ("rollup", "dep-build-tool-vuln", Severity.INFO),
        ("babel/plugin-transform-modules-systemjs", "dep-build-tool-vuln", Severity.INFO),
        # (0.14.1) rated by GitHub's label, at most high (was capped at medium)
        ("babel/runtime", "dep-vuln", Severity.HIGH),
        ("rollup/plugin-commonjs", "dep-vuln", Severity.HIGH),
        # (0.15) malware in a build tool: "possible", not "found" (his decision 2026-11-22)
        ("esbuild", "dep-malicious-build", Severity.HIGH),
    }
    info = [f for f in fs if f.rule_id == "dep-build-tool-vuln"]
    assert score(info, True).score == 100
    assert "isn't part of the card's JavaScript" in info[0].message


def test_the_stand_ins_history_from_the_lockfile_and_npms_date(monkeypatch):
    """(his ask 2026-11-22) When npm emptied the name, and whether the app's lockfile held
    it before then. Fakes for npm and GitHub: nothing goes out."""
    from sniff_test.analyzers import npm_meta

    monkeypatch.setattr(
        npm_meta.http, "lookup_json",
        lambda url, timeout: {"time": {"0.0.1-security": "2020-03-12T18:00:00.000Z"}},
    )  # fmt: skip

    class GH:
        def __init__(self, commits, text):
            self.commits, self.text, self.asked = commits, text, []

        def get_json(self, path):
            self.asked.append(path)
            return self.commits

        def file_at(self, owner, name, path, ref):
            return self.text

    never = GH([], None)
    tell = npm_meta.standin_history("acme/card", never)("package-lock.json")
    assert "before the project's lockfile existed" in tell("node.js")
    assert never.asked == [
        "/repos/acme/card/commits?path=package-lock.json&until=2020-03-12T18:00:00.000Z&per_page=1"
    ]
    after = GH([{"sha": "abc"}], '{"packages": {"node_modules/other": {}}}')
    assert "added to the project's lockfile after npm emptied it on 2020-03-12" in (
        npm_meta.standin_history("acme/card", after)("package-lock.json")("node.js")
    )
    before = GH([{"sha": "abc"}], '{"packages": {"node_modules/node.js": {}}}')
    said = npm_meta.standin_history("acme/card", before)("package-lock.json")("node.js")
    assert "may have been installed on the developer's machine" in said
    # a name that isn't npm's, or a lookup that fails: nothing said
    assert npm_meta.standin_history("acme/card", before)("package-lock.json")("../x") == ""

    def boom(url, timeout):
        raise npm_meta.http.HttpError("rate limited")

    monkeypatch.setattr(npm_meta.http, "lookup_json", boom)
    assert npm_meta.standin_history("acme/card", before)("package-lock.json")("node.js") == ""
    assert npm_meta.standin_history(None, before) is None


@pytest.mark.parametrize(
    "provenance,links,rule,severity",
    [
        # PyPI's provenance names a workflow in the app owner's GitHub account
        ({"attestation_bundles": [{"publisher": {"kind": "GitHub",
                                                 "repository": "Acme-Owner/pymungo"}}]},
         {}, "dep-lookalike-own", Severity.INFO),
        # only a link to the owner's account: anyone can type one
        (None, {"Repository": "https://github.com/acme-owner/pymungo"}, "dep-typosquat",
         Severity.MEDIUM),
        # someone else's workflow, someone else's link: as before
        ({"attestation_bundles": [{"publisher": {"kind": "GitHub",
                                                 "repository": "someone/pymungo"}}]},
         {"Repository": "https://github.com/someone/pymungo"}, "dep-typosquat", Severity.HIGH),
        # a link that only starts like the owner's account
        (None, {"Home": "https://github.com/acme-owner-evil/x"}, "dep-typosquat", Severity.HIGH),
    ],
)  # fmt: skip
def test_a_lookalike_name_tied_to_the_apps_owner(monkeypatch, provenance, links, rule, severity):
    """(his decision 2026-11-22) A name one typo from a popular package that contains the
    app's own name is a blind spot alone (a `mysql` app could mistype `mysqlclient`): the
    tie must be to the owner. Fakes for PyPI: nothing goes out."""
    meta = {"info": {"version": "0.1.3", "project_urls": links},
            "releases": {"0.1.3": [{"filename": "pymungo-0.1.3-py3-none-any.whl"}]}}  # fmt: skip

    def fake(url, timeout):
        if url.endswith("/provenance"):
            assert url == ("https://pypi.org/integrity/pymungo/0.1.3/"
                           "pymungo-0.1.3-py3-none-any.whl/provenance")  # fmt: skip
            return provenance
        return meta

    monkeypatch.setattr(pypi_meta.http, "lookup_json", fake)
    monkeypatch.setattr(pypi_meta, "typosquat_target", lambda n, *a: "requests")
    monkeypatch.setattr(pypi_meta.http, "get_json", lambda url: {})
    result = pypi_meta.run([reqs.parse("pymungo")], None, None, owner="acme-owner")
    [f] = [f for f in result.findings if f.rule_id.startswith("dep-")]
    assert (f.rule_id, f.severity) == (rule, severity)
    if rule == "dep-lookalike-own":
        assert "their own library" in f.message
    # offline: no lookup, unchanged
    off = pypi_meta.run([reqs.parse("pymungo")], None, None, online=False, owner="acme-owner")
    assert [(x.rule_id, x.severity) for x in off.findings] == [("dep-typosquat", Severity.HIGH)]
