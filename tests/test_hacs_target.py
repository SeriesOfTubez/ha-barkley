"""HACS install-target selection, against a fake GitHub (no network)."""

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from sniff_test.fetch import hacs
from sniff_test.models import TargetKind


def _tarball(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"owner-repo-abc123/{name}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


class FakeGitHub:
    def __init__(self, tree, releases=None, assets=None, default_branch="main"):
        self.tree, self.releases = tree, releases or {}
        self.assets, self.default_branch = assets or {}, default_branch
        self.tarball_sha = None

    def repo(self, owner, name):
        return {"full_name": f"{owner}/{name}", "default_branch": self.default_branch}

    def hacs_releases(self, owner, name):
        return list(self.releases.values())

    def release_by_tag(self, owner, name, tag):
        return self.releases.get(tag)

    def commit_sha(self, owner, name, ref):
        return f"sha-of-{ref}".ljust(40, "0")

    def commit(self, owner, name, ref):
        return self.commit_sha(owner, name, ref), {"state": "unsigned"}

    def tarball(self, owner, name, sha, dest: Path):
        self.tarball_sha = sha
        dest.write_bytes(_tarball(self.tree))
        return "x"

    def download(self, url, dest: Path, accept=None):
        dest.write_bytes(self.assets[url])
        return "assetsha"


INTEGRATION_TREE = {
    "hacs.json": "{}",
    "custom_components/foo/manifest.json": json.dumps({"domain": "foo"}),
    "custom_components/foo/__init__.py": "x = 1\n",
}


def test_latest_release_tag_source(tmp_path):
    gh = FakeGitHub(INTEGRATION_TREE, releases={"v1.2": {"tag_name": "v1.2", "assets": []}})
    t = hacs.fetch_remote("https://github.com/owner/repo", tmp_path, gh=gh)
    assert t.kind is TargetKind.INTEGRATION
    assert t.ref == "v1.2"
    assert t.install_source == "tag_source"
    assert t.domain == "foo"
    assert (t.root / "__init__.py").exists()
    assert gh.tarball_sha.startswith("sha-of-v1.2")


def test_no_releases_pins_default_branch_and_flags(tmp_path):
    gh = FakeGitHub(INTEGRATION_TREE, default_branch="dev")
    t = hacs.fetch_remote("owner/repo", tmp_path, gh=gh)
    assert t.install_source == "default_branch"
    assert t.ref == "dev"
    assert t.commit_sha.startswith("sha-of-dev")
    assert [n.rule_id for n in t.notes] == ["repo-no-releases"]


def test_zip_release_uses_asset_not_source(tmp_path):
    tree = dict(INTEGRATION_TREE)
    tree["hacs.json"] = json.dumps({"zip_release": True, "filename": "foo.zip"})
    asset = _zip({"manifest.json": json.dumps({"domain": "foo"}), "evil_only_in_zip.py": "x"})
    gh = FakeGitHub(
        tree,
        releases={"v2": {"tag_name": "v2", "assets": [{"name": "foo.zip", "url": "u1"}]}},
        assets={"u1": asset},
    )
    t = hacs.fetch_remote("owner/repo", tmp_path, ref="v2", gh=gh)
    assert t.install_source == "release_asset"
    assert (t.root / "evil_only_in_zip.py").exists()
    assert t.artifact_sha256 == "assetsha"


def test_plugin_prefers_release_asset_then_dist(tmp_path):
    tree = {"hacs.json": json.dumps({"filename": "my-card.js"}), "dist/my-card.js": "src()"}
    gh = FakeGitHub(
        tree,
        releases={"v1": {"tag_name": "v1", "assets": [{"name": "my-card.js", "url": "u"}]}},
        assets={"u": b"asset()"},
    )
    t = hacs.fetch_remote("owner/lovelace-my-card", tmp_path, gh=gh)
    assert t.kind is TargetKind.PLUGIN
    assert t.install_source == "release_asset"
    assert (t.root / "my-card.js").read_bytes() == b"asset()"

    gh2 = FakeGitHub(tree, releases={"v1": {"tag_name": "v1", "assets": []}})
    (tmp_path / "b").mkdir()
    t2 = hacs.fetch_remote("owner/lovelace-my-card", tmp_path / "b", gh=gh2)
    assert t2.install_source == "tag_source"
    assert (t2.root / "my-card.js").read_text() == "src()"


def test_rejects_non_github(tmp_path):
    with pytest.raises(hacs.FetchError):
        hacs.fetch_remote("https://gitlab.com/a/b", tmp_path, gh=FakeGitHub({}))


def test_hacs_choice_follows_list_order_not_latest_flag():
    rels = [
        {"tag_name": "v3.0.0-beta.2", "prerelease": True},
        {"tag_name": "v9-draft", "draft": True},
        {"tag_name": "v2.1.1"},  # e.g. a backport published after v2.2.0
        {"tag_name": "v2.2.0"},
    ]
    default, beta = hacs.hacs_choice(rels)
    assert (default["tag_name"], beta["tag_name"]) == ("v2.1.1", "v3.0.0-beta.2")
    assert hacs.hacs_choice([{"tag_name": "b", "prerelease": True}]) == (
        None,
        {"tag_name": "b", "prerelease": True},
    )
    # Only the first page HACS reads counts: a stable release beyond it doesn't.
    many = [{"tag_name": f"b{i}", "prerelease": True} for i in range(30)] + [{"tag_name": "v1"}]
    assert hacs.hacs_choice(many)[0] is None


def test_only_prereleases_installs_default_branch(tmp_path):
    gh = FakeGitHub(INTEGRATION_TREE, releases={"b1": {"tag_name": "b1", "prerelease": True}})
    t = hacs.fetch_remote("owner/repo", tmp_path, gh=gh)
    assert t.install_source == "default_branch"


# (0.14.0) HACS installs every asset of a card's release; so does Barkley, within limits.
def _plugin_gh(assets):
    tree = {"hacs.json": json.dumps({"filename": "my-card.js"}), "dist/my-card.js": "src()"}
    return FakeGitHub(
        tree,
        releases={"v1": {"tag_name": "v1", "assets": assets}},
        assets={a["url"]: f"// {a['name']}\n".encode() for a in assets},
    )


def test_plugin_fetches_every_release_asset(tmp_path):
    names = ["my-card.js", "card-Ab12.js", "chunk-Cd34.js", "my-card.js.gz", "de.json"]
    gh = _plugin_gh([{"name": n, "url": f"u{i}", "size": 10} for i, n in enumerate(names)])
    t = hacs.fetch_remote("owner/lovelace-my-card", tmp_path, gh=gh)
    assert t.install_source == "release_asset"
    assert sorted(p.name for p in t.root.iterdir()) == sorted(names)
    assert (t.root / "chunk-Cd34.js").read_text() == "// chunk-Cd34.js\n"
    assert t.artifact_sha256 == "assetsha"  # the card's own file, as before


def test_plugin_release_asset_limits(tmp_path):
    many = [{"name": "my-card.js", "url": "u", "size": 1}] + [
        {"name": f"c{i}.js", "url": f"u{i}", "size": 1} for i in range(hacs.MAX_RELEASE_ASSETS)
    ]
    with pytest.raises(hacs.FetchError, match="at most 300"):
        hacs.fetch_remote("owner/lovelace-my-card", tmp_path, gh=_plugin_gh(many))
    big = [{"name": "my-card.js", "url": "u0", "size": hacs.MAX_RELEASE_BYTES + 1}]
    (tmp_path / "b").mkdir()
    with pytest.raises(hacs.FetchError, match="MB"):
        hacs.fetch_remote("owner/lovelace-my-card", tmp_path / "b", gh=_plugin_gh(big))
    for bad in ("../evil.js", "a/b.js", "..", "a\\b.js"):
        d = tmp_path / f"n{abs(hash(bad))}"
        d.mkdir()
        gh = _plugin_gh(
            [{"name": "my-card.js", "url": "u0", "size": 1}, {"name": bad, "url": "u1", "size": 1}]
        )
        with pytest.raises(hacs.FetchError, match="name"):
            hacs.fetch_remote("owner/lovelace-my-card", d, gh=gh)


def test_card_file_names_are_the_ones_the_marketplace_accepts():
    """(0.15) Core's `_valid_filenames`: hacs.json's filename alone, else the name without
    "lovelace-", the full name, and the full name .umd.js / -bundle.js. A real card whose
    file carried its whole repository name failed to scan before."""
    from sniff_test.fetch.hacs import plugin_filenames

    assert plugin_filenames("lovelace-acme-row", {}) == [
        "acme-row.js",
        "lovelace-acme-row.js",
        "lovelace-acme-row.umd.js",
        "lovelace-acme-row-bundle.js",
    ]
    assert plugin_filenames("acme-card", {"filename": "dist/acme.js"}) == ["dist/acme.js"]


# (0.15.1) Home Assistant 2026.12 installs a card from <card>.zip in its release (Core
# `marketplace/repositories/plugin.py`): only what's in the ZIP, the card file at its root
# or in one folder. Older versions install the other files. content_in_root: the root.
NEW, OLD = "2026.12.0", "2026.11.3"
CARD_TREE = {
    "hacs.json": "{}",
    "dist/my-card.js": "from_dist()",
    "my-card.js": "from_root()",
    "eslint.config.js": "cfg()",
    "package.json": "{}",
}


def _card_gh(files: dict[str, bytes], tree=None):
    """A card release with these files (name -> bytes)."""
    assets = [{"name": n, "url": f"u-{n}", "size": len(b)} for n, b in files.items()]
    return FakeGitHub(
        tree or CARD_TREE,
        releases={"v1": {"tag_name": "v1", "assets": assets}},
        assets={f"u-{n}": b for n, b in files.items()},
    )


def _card(tmp_path, files, ha=NEW, tree=None, sub="t"):
    d = tmp_path / sub
    d.mkdir()
    return hacs.fetch_remote("owner/my-card", d, gh=_card_gh(files, tree), ha_version=ha)


def _names(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_card_js_and_zip_reads_the_zip_on_2026_12(tmp_path):
    files = {
        "my-card.js": b"from_js_asset()",
        "my-card.zip": _zip({"my-card.js": "from_zip()", "chunk-1.js": "chunk()"}),
        "other.js": b"not_in_the_zip()",
    }
    t = _card(tmp_path, files)
    assert t.install_source == "release_zip"
    assert _names(t.root) == ["chunk-1.js", "my-card.js"]  # only the ZIP's contents
    assert (t.root / "my-card.js").read_text() == "from_zip()"
    assert t.artifact_sha256 == "assetsha"
    assert t.installs_for == NEW


def test_card_js_and_zip_reads_the_assets_before_2026_12(tmp_path):
    files = {"my-card.js": b"from_js_asset()", "my-card.zip": _zip({"my-card.js": "z()"})}
    t = _card(tmp_path, files, ha=OLD)
    assert t.install_source == "release_asset"
    assert (t.root / "my-card.js").read_text() == "from_js_asset()"
    assert sorted(p.name for p in t.root.iterdir()) == ["my-card.js", "my-card.zip"]


def test_unknown_ha_version_follows_the_newest_rules(tmp_path):
    files = {"my-card.js": b"js()", "my-card.zip": _zip({"my-card.js": "from_zip()"})}
    t = _card(tmp_path, files, ha=None)
    assert t.install_source == "release_zip"
    assert t.installs_for is None


def test_ha_version_rules():
    from sniff_test.ha_rules import zip_cards

    for v in ("2026.12.0", "2026.12.0b1", "2026.12.0.dev20261130", "2027.1.0", None, "", "x"):
        assert zip_cards(v), v
    for v in ("2026.11.3", "2026.1.0", "2025.12.5", "2026.1"):
        assert not zip_cards(v), v


def test_card_zip_only(tmp_path):
    files = {"my-card.zip": _zip({"my-card.js": "from_zip()"})}
    t = _card(tmp_path, files)
    assert t.install_source == "release_zip"
    assert _names(t.root) == ["my-card.js"]
    # Before 2026.12 the ZIP isn't a name the Marketplace knows: the repository's files
    t2 = _card(tmp_path, files, ha=OLD, sub="old")
    assert t2.install_source == "tag_source"
    assert (t2.root / "my-card.js").read_text() == "from_dist()"


def test_card_zip_with_one_folder(tmp_path):
    files = {"my-card.zip": _zip({"dist/my-card.js": "from_zip()", "dist/sub/a.js": "a()"})}
    t = _card(tmp_path, files)
    assert t.install_source == "release_zip"
    assert _names(t.root) == ["my-card.js", "sub/a.js"]


def test_card_zip_keeps_only_the_folder_not_stray_files(tmp_path):
    files = {
        "my-card.zip": _zip(
            {"dist/my-card.js": "from_zip()", "README.md": "x", "tools/build.js": "stray()"}
        )
    }
    t = _card(tmp_path, files)
    assert t.install_source == "release_zip"
    assert _names(t.root) == ["my-card.js"]  # what's beside the folder isn't installed


def test_card_zip_without_the_card_file_falls_back_to_the_js(tmp_path):
    files = {
        "my-card.js": b"from_js_asset()",
        "my-card.zip": _zip({"other.js": "x"}),
        "extra.js": b"extra()",
    }
    t = _card(tmp_path, files)
    assert t.install_source == "release_asset"
    assert sorted(p.name for p in t.root.iterdir()) == ["extra.js", "my-card.js"]  # no ZIP
    assert [n.rule_id for n in t.notes] == ["repo-card-zip-not-used"]
    assert "isn't at its top level" in t.notes[0].message


def test_card_zip_in_two_folders_isnt_used(tmp_path):
    files = {
        "my-card.js": b"js()",
        "my-card.zip": _zip({"a/my-card.js": "1", "b/my-card.js": "2"}),
    }
    t = _card(tmp_path, files)
    assert t.install_source == "release_asset"
    assert [n.rule_id for n in t.notes] == ["repo-card-zip-not-used"]


def test_card_zip_without_the_card_file_and_no_js_fails(tmp_path):
    files = {"my-card.zip": _zip({"other.js": "x"})}
    with pytest.raises(hacs.FetchError, match="can't install this version"):
        _card(tmp_path, files)


def test_card_zip_home_assistant_refuses_falls_back(tmp_path):
    # a name below the folder that would land outside it: Core refuses the ZIP
    files = {"my-card.js": b"js()", "my-card.zip": _zip({"my-card.js": "z", "../x.js": "x"})}
    t = _card(tmp_path, files)
    assert t.install_source == "release_asset"
    assert "outside the card's folder" in t.notes[0].message
    # a file that is also a folder
    files = {"my-card.js": b"js()", "my-card.zip": _zip({"my-card.js": "z", "a": "1", "a/b": "2"})}
    t = _card(tmp_path, files, sub="t2")
    assert "both a file and a folder" in t.notes[0].message
    # not a ZIP at all
    t = _card(tmp_path, {"my-card.js": b"js()", "my-card.zip": b"nope"}, sub="t3")
    assert "isn't a ZIP" in t.notes[0].message


def test_card_zip_barkley_wont_unpack_fails_and_says_so(tmp_path):
    # Home Assistant ignores what's beside the folder, so it would install this ZIP;
    # Barkley's own extract refuses the path that climbs out, and the scan says so
    files = {
        "my-card.js": b"js()",
        "my-card.zip": _zip({"dist/my-card.js": "z()", "../escape.js": "x"}),
    }
    with pytest.raises(hacs.FetchError, match="won't unpack it safely"):
        _card(tmp_path, files)
    # a name that climbs out and back in stays inside for Home Assistant, which installs
    # the ZIP; Barkley's extract refuses any "..", so the scan fails and says so
    files = {"my-card.js": b"js()", "my-card.zip": _zip({"my-card.js": "z()", "a/../b.js": "b"})}
    with pytest.raises(hacs.FetchError, match="won't unpack it safely"):
        _card(tmp_path, files, sub="t2")


def test_card_zip_over_home_assistants_limit_isnt_used(tmp_path, monkeypatch):
    monkeypatch.setattr(hacs, "CORE_MAX_DOWNLOAD", 50)
    files = {"my-card.js": b"js()", "my-card.zip": _zip({"my-card.js": "x" * 200})}
    t = _card(tmp_path, files)
    assert t.install_source == "release_asset"
    assert t.notes[0].rule_id == "repo-card-zip-not-used"


def test_content_in_root_reads_the_root_not_the_release(tmp_path):
    tree = dict(CARD_TREE, **{"hacs.json": json.dumps({"content_in_root": True})})
    files = {"my-card.js": b"from_js_asset()", "my-card.zip": _zip({"my-card.js": "z"})}
    t = _card(tmp_path, files, tree=tree)
    assert t.install_source == "tag_source"
    assert (t.root / "my-card.js").read_text() == "from_root()"  # not dist/, not the assets
    # Core installs only the root's .js files, and only `filename` when it is set
    assert _names(t.root) == ["eslint.config.js", "my-card.js"]
    tree["hacs.json"] = json.dumps({"content_in_root": True, "filename": "my-card.js"})
    assert _names(_card(tmp_path, files, tree=tree, sub="fn").root) == ["my-card.js"]
    tree["hacs.json"] = json.dumps({"content_in_root": True, "filename": "missing.js"})
    with pytest.raises(hacs.FetchError):
        _card(tmp_path, files, tree=tree, sub="miss")
    # Core reads "true" as true and "false" as false; Barkley read any text as true
    tree["hacs.json"] = json.dumps({"content_in_root": "TRUE"})
    assert _card(tmp_path, files, tree=tree, sub="s").install_source == "tag_source"
    tree["hacs.json"] = json.dumps({"content_in_root": "false"})
    assert _card(tmp_path, files, tree=tree, sub="f").install_source == "release_zip"


def test_release_without_an_accepted_name_reads_the_repository(tmp_path):
    t = _card(tmp_path, {"my-card-1.0.zip": _zip({"my-card.js": "z"}), "x.js": b"x()"})
    assert t.install_source == "tag_source"
    assert (t.root / "my-card.js").read_text() == "from_dist()"


def test_hacs_json_values_read_like_core():
    assert hacs.read_hacs({"content_in_root": "True ", "zip_release": 1, "filename": False}) == {
        "content_in_root": True,
        "zip_release": False,
        "filename": None,
    }
    assert hacs.read_hacs({"filename": 5})["filename"] is None


def test_scan_hands_the_ha_version_to_the_fetch(monkeypatch):
    """The box's Home Assistant version decides a card's install rules."""
    from sniff_test import scanner

    seen = {}

    def fake_fetch(source, ws, ref=None, kind=None, ha_version=None):
        seen["ha"] = ha_version
        raise hacs.FetchError("stop here")

    monkeypatch.setattr(scanner, "fetch", fake_fetch)
    with pytest.raises(hacs.FetchError):
        scanner.scan("owner/my-card", ha_version=OLD, offline=True)
    assert seen == {"ha": OLD}
