"""Work out exactly which bytes HACS would install, and fetch them.

Mirrors HACS's install logic closely enough for security purposes:
- version: the requested tag, else the latest (non-prerelease) release, else, as HACS does
  for repos without releases, the default branch, pinned here to its commit SHA;
- integrations: `zip_release` + `filename` -> that release asset; otherwise
  `custom_components/<domain>/` from the tag's source (or repo root with `content_in_root`);
- plugins (cards): (0.15.1) from Home Assistant 2026.12, what's in `<card>.zip` when
  the release has one; else every asset of the release, when one of them has a name the
  Marketplace accepts; else `dist/`, else the repo root (only the root with
  `content_in_root`).

We always also download the full source tree at the resolved commit (`source_root`),
which later analyzers use for lockfiles and release-vs-source comparison.
"""

from __future__ import annotations

import json
import lzma
import posixpath
import zipfile
import zlib
from pathlib import Path
from typing import Any

from sniff_test.fetch.github import GitHub, parse_repo
from sniff_test.ha_rules import zip_cards
from sniff_test.models import Category, Finding, Severity, Target, TargetKind
from sniff_test.workspace import (
    UnsafeArchiveError,
    copy_tree_safely,
    extract,
    new_subdir,
    single_top_dir,
)


class FetchError(Exception):
    pass


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _manifest_bool(value: Any) -> bool:
    """Core's `manifest_bool` (2026.12, `marketplace/utils/validate.py`): a boolean, or
    the string "true"/"false" in any case; any other value is left out (False)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return False


def read_hacs(raw: dict[str, Any]) -> dict[str, Any]:
    """The hacs.json keys Barkley acts on, read the way the Marketplace reads them.
    (0.15.1) Before, any non-empty value counted as true, even the string "false", and
    `filename` could be a number or `false`."""
    filename = raw.get("filename")
    return {
        "content_in_root": _manifest_bool(raw.get("content_in_root")),
        "zip_release": _manifest_bool(raw.get("zip_release")),
        "filename": filename if isinstance(filename, str) else None,
    }


def detect_kind(source_root: Path, hacs: dict[str, Any]) -> TargetKind:
    if (source_root / "custom_components").is_dir():
        return TargetKind.INTEGRATION
    if hacs.get("content_in_root") and (source_root / "manifest.json").is_file():
        return TargetKind.INTEGRATION
    return TargetKind.PLUGIN


def integration_dir(source_root: Path, hacs: dict[str, Any]) -> tuple[Path, list[Finding]]:
    notes: list[Finding] = []
    if hacs.get("content_in_root"):
        return source_root, notes
    cc = source_root / "custom_components"
    subdirs = sorted(p for p in cc.iterdir() if p.is_dir()) if cc.is_dir() else []
    if not subdirs:
        raise FetchError("no custom_components/<domain>/ directory found")
    if len(subdirs) > 1:
        notes.append(
            Finding(
                rule_id="repo-multiple-integrations",
                title="Repository ships more than one integration directory",
                severity=Severity.INFO,
                category=Category.REPO,
                message=(
                    f"Found {len(subdirs)} directories under custom_components/; "
                    f"HACS installs only the first ({subdirs[0].name}). Only that one is scanned."
                ),
                analyzer="fetch",
            )
        )
    return subdirs[0], notes


def plugin_filenames(repo_name: str, hacs: dict[str, Any]) -> list[str]:
    """The file names Home Assistant's Marketplace accepts for a card (Core 2026.11,
    `marketplace/repositories/plugin.py` `_valid_filenames`): hacs.json's `filename`
    alone when it is set, else the repository's name without "lovelace-", the full
    name, and the full name with .umd.js or -bundle.js. (0.15) The full name was
    missing, so a real card whose file is named after its whole repository failed."""
    if fn := hacs.get("filename"):
        return [fn]
    return [
        f"{repo_name.replace('lovelace-', '')}.js",
        f"{repo_name}.js",
        f"{repo_name}.umd.js",
        f"{repo_name}-bundle.js",
    ]


def _manifest_domain(root: Path) -> str | None:
    domain = _read_json(root / "manifest.json").get("domain")
    return str(domain) if domain else None


def _plugin_from_tree(
    source_root: Path, names: list[str], dest: Path, hacs: dict[str, Any] | None = None
) -> bool:
    """Copy the card files HACS would pick from the repo tree into dest. (0.15.1) With
    `content_in_root` only the repository root counts (Core `_update_filenames_from_tree`)."""
    if hacs and hacs["content_in_root"]:
        return _root_card_files(source_root, names, dest, hacs["filename"])
    for location in (source_root / "dist", source_root):
        if not location.is_dir():
            continue
        if _copy_card_files(location, names, dest):
            return True
    # Fallback: any .js in dist/ (HACS would reject the repo, but scan what's there).
    js = sorted((source_root / "dist").glob("*.js")) if (source_root / "dist").is_dir() else []
    for p in js:
        (dest / p.name).write_bytes(p.read_bytes())
    return bool(js)


def _root_card_files(root: Path, names: list[str], dest: Path, filename: str | None) -> bool:
    """(0.15.1) content_in_root: what Core installs from the repository root (2026.12,
    `_update_filenames_from_tree`, `_dashboard_resource_files`, `_wanted_contents`): the
    card needs an accepted name at the root; then hacs.json's `filename` alone when it is
    set, else every `.js` file at the root."""
    present = {p.name: p for p in root.iterdir() if p.is_file() and not p.is_symlink()}
    if not any(n in present for n in names):
        return False
    for n in [filename] if filename else [n for n in present if n.endswith(".js")]:
        (dest / n).write_bytes(present[n].read_bytes())
    return True


def _copy_card_files(location: Path, names: list[str], dest: Path) -> bool:
    if not location.is_dir():
        return False
    present = {p.name.lower() for p in location.iterdir() if p.is_file()}
    if not any(n.lower() in present for n in names):
        return False
    for p in location.iterdir():
        if p.is_file() and p.suffix in (".js", ".mjs", ".gz", ".map", ".json"):
            (dest / p.name).write_bytes(p.read_bytes())
    return True


# (0.15.1) Core's limits for a card's ZIP (`marketplace/const.py`): over them it isn't used
CORE_MAX_DOWNLOAD = 100 * 1024 * 1024
CORE_MAX_MEMBERS = 50_000


def _archive_name(filename: str) -> str | None:
    return f"{filename.removesuffix('.js')}.zip" if filename.endswith(".js") else None


def release_card_file(asset_names: set[str], names: list[str], zips: bool) -> str | None:
    """The card's file name, from the release's assets (Core
    `_release_resource_filename`): a file with an accepted name wins, else (2026.12 on)
    the first accepted name whose ZIP is there. None: the release isn't used."""
    for n in names:
        if n in asset_names:
            return n
    if zips:
        for n in names:
            if _archive_name(n) in asset_names:
                return n
    return None


class _ZipNotUsed(Exception):
    """Home Assistant wouldn't use this ZIP (it falls back, or the install fails)."""


def _zip_folder(names: list[str], card: str) -> str | None:
    """Core `_resource_folder`: "" when the card file is at the ZIP's root, else the one
    folder holding it as <folder>/<file>; None when neither."""
    if card in names:
        return ""
    folders = [
        n.split("/")[0]
        for n in names
        if n.count("/") == 1 and n.split("/")[0] and n == f"{n.split('/')[0]}/{card}"
    ]
    return folders[0] if len(folders) == 1 else None


def _check_zip_like_core(path: Path, card: str) -> str:
    """Core's checks before it unpacks a card's ZIP (`_extract_resource_archive`), on
    the bytes only: nothing in it runs. Returns the folder to keep; raises _ZipNotUsed
    with the reason when Home Assistant wouldn't use the ZIP."""
    if path.stat().st_size > CORE_MAX_DOWNLOAD:
        raise _ZipNotUsed("it is larger than the 100 MB Home Assistant downloads")
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > CORE_MAX_MEMBERS:
                raise _ZipNotUsed(f"it holds more than {CORE_MAX_MEMBERS:,} files")
            if sum(i.file_size for i in infos) > CORE_MAX_DOWNLOAD:
                raise _ZipNotUsed("it unpacks to more than 100 MB")
            folder = _zip_folder(zf.namelist(), card)
            if folder is None:
                raise _ZipNotUsed(f"{card} isn't at its top level or in a single folder")
            try:
                bad = zf.testzip()
            except (NotImplementedError, RuntimeError, EOFError, OSError, ValueError,
                    zipfile.BadZipFile, zlib.error, lzma.LZMAError) as e:  # fmt: skip
                raise _ZipNotUsed(f"a file in it can't be read ({type(e).__name__})") from e
            if bad:
                raise _ZipNotUsed("a file in it is damaged")
            kept = [_below(i.filename, folder) for i in infos]
            files = {k for k, i in zip(kept, infos, strict=True) if k and not i.is_dir()}
            for k, i in zip(kept, infos, strict=True):
                if not k:
                    continue
                # Core `resolve_in_directory`: only a name that resolves outside counts
                norm = posixpath.normpath(k)
                if k.startswith("/") or norm == ".." or norm.startswith("../"):
                    raise _ZipNotUsed("a file in it would land outside the card's folder")
                parts = k.rstrip("/").split("/")
                if any("/".join(parts[:d]) in files for d in range(1, len(parts) + i.is_dir())):
                    raise _ZipNotUsed("a name in it is both a file and a folder")
    except zipfile.BadZipFile as e:
        raise _ZipNotUsed("it isn't a ZIP Home Assistant can open") from e
    return folder


def _below(name: str, folder: str) -> str | None:
    """Core `_path_below`: the name inside `folder`, None (or "") for anything else."""
    if not folder:
        return name
    return name[len(folder) + 1 :] if name.startswith(f"{folder}/") else None


def _card_from_zip(
    gh: GitHub, asset: dict[str, Any], card: str, ws: Path
) -> tuple[Path, str, list[str]]:
    """Download the card's ZIP, check it like Home Assistant, unpack it with Barkley's
    own safe extract. Returns (the folder Home Assistant installs, sha256, skipped links).
    _ZipNotUsed: Home Assistant wouldn't use it. FetchError: Barkley won't unpack it."""
    if int(asset.get("size") or 0) > CORE_MAX_DOWNLOAD:
        raise _ZipNotUsed("it is larger than the 100 MB Home Assistant downloads")
    path = ws / "card.zip"
    digest = gh.download(asset["url"], path)
    folder = _check_zip_like_core(path, card)
    out = new_subdir(ws, "zip")
    try:
        links = [str(out / n) for n in extract(path, out)]
    except UnsafeArchiveError as e:
        raise FetchError(
            f"The release's {asset['name']} is what Home Assistant installs, and Barkley "
            f"won't unpack it safely ({e}), so it can't check this version."
        ) from e
    root = out / folder if folder else out
    if not (root / card).is_file():  # e.g. the card file was a link, which is skipped
        raise FetchError(
            f"Barkley couldn't read {card} from the release's {asset['name']}, so it can't "
            "check this version."
        )
    return root, digest, links


def _zip_not_used_note(zip_name: str, why: str) -> Finding:
    return Finding(
        rule_id="repo-card-zip-not-used",
        title="Home Assistant skips the release's ZIP",
        severity=Severity.INFO,
        category=Category.REPO,
        message=(
            f"The release has {zip_name}, but Home Assistant can't use it: {why}. It "
            "installs the release's other files instead, and Barkley checked those."
        ),
        analyzer="fetch",
    )


# (0.14.0) Limits for a card release's assets, now that all of them are fetched. One
# file was capped at github.MAX_DOWNLOAD_BYTES (256 MB) before; the whole set gets the
# same cap. Real chunked cards are far below both (102 assets, 5 MB; 51 assets, 3.4 MB).
MAX_RELEASE_ASSETS = 300
MAX_RELEASE_BYTES = 256 * 1024 * 1024


def _release_assets(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The assets to fetch, after the limits and a check of each name (a plain file
    name, as HACS writes it into the card's folder). Over a limit: FetchError, so the
    scan is never reported as if it had read everything."""
    if len(assets) > MAX_RELEASE_ASSETS:
        raise FetchError(
            f"The release has {len(assets)} files; HACS would install all of them and "
            f"Barkley reads at most {MAX_RELEASE_ASSETS}, so it can't check this version."
        )
    total = sum(int(a.get("size") or 0) for a in assets)
    if total > MAX_RELEASE_BYTES:
        raise FetchError(
            f"The release's files add up to {total // (1024 * 1024)} MB; Barkley reads at "
            f"most {MAX_RELEASE_BYTES // (1024 * 1024)} MB per version, so it can't check it."
        )
    for a in assets:
        n = str(a.get("name", ""))
        if not n or n in (".", "..") or "/" in n or "\\" in n or "\0" in n or len(n) > 255:
            raise FetchError(f"A release file has a name Barkley won't write: {n[:80]!r}")
    return assets


HACS_RELEASE_WINDOW = 30


def hacs_choice(
    releases: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """(default, beta): what HACS 2.0 installs, and what it offers with "show beta" on.

    HACS (`repositories/base.py`, `common_update_data`) walks the first page of
    `releases.list` (30, in API order), skips drafts, and installs the first
    non-prerelease as `last_version`. A prerelease listed before it is offered only
    with "show beta". No stable release in that window means the default branch. This
    is not GitHub's `/releases/latest`, which follows the "make latest" flag.
    """
    default = beta = None
    for r in releases[:HACS_RELEASE_WINDOW]:
        if r.get("draft"):
            continue
        if r.get("prerelease"):
            beta = beta or r
            continue
        default = r
        break
    return default, beta


def _no_release_note(default_branch: str, sha: str) -> Finding:
    return Finding(
        rule_id="repo-no-releases",
        title="No releases: HACS installs whatever is on the default branch",
        severity=Severity.LOW,
        category=Category.REPO,
        message=(
            f"The repository has no GitHub releases, so HACS installs the tip of "
            f"'{default_branch}'. Scanned commit {sha[:12]}; any later push changes what "
            f"you get, with no release step in between."
        ),
        analyzer="fetch",
    )


def fetch_remote(
    source: str,
    ws: Path,
    ref: str | None = None,
    kind: TargetKind | None = None,
    gh: GitHub | None = None,
    ha_version: str | None = None,
) -> Target:
    parsed = parse_repo(source)
    if not parsed:
        raise FetchError(f"not a GitHub repository: {source}")
    owner, name = parsed
    gh = gh or GitHub.from_env()
    repo = gh.repo(owner, name)
    full_name: str = repo["full_name"]
    owner, name = full_name.split("/", 1)

    notes: list[Finding] = []
    if ref:
        release = gh.release_by_tag(owner, name, ref)
        install_source = "tag_source"
    else:
        release, _beta = hacs_choice(gh.hacs_releases(owner, name))
        if release:
            ref = release["tag_name"]
            install_source = "tag_source"
        else:
            ref = repo["default_branch"]
            install_source = "default_branch"
    sha, signature = gh.commit(owner, name, ref)
    if install_source == "default_branch":
        notes.append(_no_release_note(ref, sha))

    tarball = ws / "source.tar.gz"
    gh.tarball(owner, name, sha, tarball)
    src_dir = new_subdir(ws, "source")
    links = [str(src_dir / n) for n in extract(tarball, src_dir)]  # (0.15.1, #44)
    source_root = single_top_dir(src_dir)
    hacs = read_hacs(_read_json(source_root / "hacs.json"))
    kind = kind or detect_kind(source_root, hacs)
    assets = {a["name"]: a for a in (release or {}).get("assets", [])}

    install = new_subdir(ws, "install")
    artifact_sha: str | None = None
    downloads: int | None = None

    if kind is TargetKind.INTEGRATION:
        filename = hacs.get("filename")
        if hacs.get("zip_release") and filename and filename in assets:
            asset_path = ws / "asset.zip"
            artifact_sha = gh.download(assets[filename]["url"], asset_path)
            downloads = _count(assets[filename])
            links += [str(install / n) for n in extract(asset_path, install)]
            root = install
            install_source = "release_asset"
        else:
            if hacs.get("zip_release"):
                notes.append(
                    Finding(
                        rule_id="repo-release-asset-missing",
                        title="hacs.json expects a release zip that isn't attached",
                        severity=Severity.LOW,
                        category=Category.REPO,
                        message=(
                            f"hacs.json sets zip_release with filename={filename!r}, but release "
                            f"{ref!r} has no such asset. Scanned the tag source instead."
                        ),
                        analyzer="fetch",
                    )
                )
            root, more = integration_dir(source_root, hacs)
            notes += more
    else:
        names = plugin_filenames(name, hacs)
        zips = zip_cards(ha_version)
        # (0.15.1) The release is used only when one of its assets has a name the
        # Marketplace accepts (or, from 2026.12, that name's ZIP), and never with
        # content_in_root: then the card comes from the repository's files.
        card = None
        if assets and not hacs["content_in_root"]:
            card = release_card_file(set(assets), names, zips)
        zip_name = _archive_name(card) if card and zips else None
        root = install
        if zip_name in assets:
            try:
                root, artifact_sha, more = _card_from_zip(gh, assets[zip_name], card, ws)
            except _ZipNotUsed as e:
                if card not in assets:  # Core: no file to fall back to, the install fails
                    raise FetchError(
                        f"Home Assistant can't install this version: the release's {zip_name} "
                        f"can't be used ({e}) and the release has no {card}."
                    ) from e
                notes.append(_zip_not_used_note(str(zip_name), str(e)))
                assets.pop(str(zip_name))
            else:
                links += more
                downloads = _count(assets[zip_name])
                install_source = "release_zip"
        if card and install_source != "release_zip":
            # (0.14.0) HACS installs *every* asset of the release for a card (2.0.5,
            # `repositories/base.py` gather_files_to_download), and a card's file may
            # import the others (bundlers split code into chunks). 0.13.0 fetched only
            # the asset named like the card, so the chunks were never read.
            for a in _release_assets(list(assets.values())):
                digest = gh.download(a["url"], install / a["name"])
                if a["name"] == card:  # the card's own file, as before
                    artifact_sha = digest
                    downloads = _count(a)
            install_source = "release_asset"
        elif not card and not _plugin_from_tree(source_root, names, install, hacs):
            raise FetchError("could not locate a card .js file the way HACS would")

    return Target(
        source=source,
        kind=kind,
        root=root,
        source_root=source_root,
        repo=full_name,
        ref=ref,
        commit_sha=sha,
        install_source=install_source,
        artifact_sha256=artifact_sha,
        domain=_manifest_domain(root) if kind is TargetKind.INTEGRATION else None,
        notes=notes,
        installs_for=ha_version if kind is TargetKind.PLUGIN else None,
        requested_repo=f"{parsed[0]}/{parsed[1]}",
        repo_meta=repo,
        stars=_count(repo, "stargazers_count"),
        downloads=downloads,
        signature=signature,
        skipped_links=links,
    )


def _count(d: dict[str, Any], key: str = "download_count") -> int | None:
    v = d.get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def fetch_local(source: str, ws: Path, kind: TargetKind | None = None) -> Target:
    path = Path(source).expanduser().resolve()
    if not path.is_dir():
        raise FetchError(f"not a directory: {source}")
    src_dir = new_subdir(ws, "source")
    links = [str(src_dir / n) for n in copy_tree_safely(path, src_dir)]  # (0.15.1, #44)
    hacs = read_hacs(_read_json(src_dir / "hacs.json"))
    kind = kind or detect_kind(src_dir, hacs)
    notes: list[Finding] = []
    if kind is TargetKind.INTEGRATION:
        root, notes = integration_dir(src_dir, hacs)
    else:
        install = new_subdir(ws, "install")
        if not _plugin_from_tree(src_dir, plugin_filenames(path.name, hacs), install, hacs):
            # Local scans are for development: fall back to every .js in the tree.
            root = src_dir
        else:
            root = install
    return Target(
        source=source,
        kind=kind,
        root=root,
        source_root=src_dir,
        install_source="local",
        domain=_manifest_domain(root) if kind is TargetKind.INTEGRATION else None,
        notes=notes,
        skipped_links=links,
    )


def fetch(
    source: str,
    ws: Path,
    ref: str | None = None,
    kind: TargetKind | None = None,
    ha_version: str | None = None,
) -> Target:
    """`ha_version`: the Home Assistant version whose install rules a card follows
    (zip_cards); None, the newest."""
    if Path(source).expanduser().exists():
        return fetch_local(source, ws, kind)
    return fetch_remote(source, ws, ref=ref, kind=kind, ha_version=ha_version)
