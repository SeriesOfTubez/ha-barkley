"""Auto-sniff: watch the Marketplace for installs and updates, scan what landed, notify.

How an install is noticed (verified in Core's source at HA 2026.11.0 and on the user's box):
the Marketplace sends `marketplace_repository_install_progress` events while it installs,
the last one `progress: false` when the install ended (success or failure). No event
carries the version, so the watcher then reads the installed list (one websocket round
trip) and compares it with the snapshot it keeps in the store: a repo that wasn't there
is an install, a changed version is an update. The same comparison runs at start (what
changed while Barkley was stopped) and every `POLL` seconds as a fallback, so a missed
event or an older HA without `marketplace/subscribe` still gets its scans.

What it scans: exactly the version that landed (`Installed.installed`), never the newest
release. A stored scan of that version (for example one sniffed from search before the
install) is reused. For an update the stored scan of the version before is the diff's
old side; it is scanned if there is none.

Timing, said plainly in the panel and DOCS: since HA 2026.11 a *new* integration runs as
soon as it's installed (the frontend opens its config flow at once, which imports its
code), so for a new install the auto-sniff comes after the code ran once; the protection
for a new install is sniffing it from search first. An update's code waits for a restart,
so its sniff and diff come before it runs. Barkley reports; it never moves, refuses or
blocks anything (user decision 2026-11-10).

Notifications go through HA's own services: persistent_notification (the bell) and an
optional notify.<target>, either or both, or neither (0.15, #29: Send notifications to,
Disabled). Their text is built from validated repo names and versions, scores, verdicts
and the fixed titles of rules: never from scanned text (README, code, evidence).

A restart in the middle of a sniff (an app rebuild, a host reboot) can't lose the change:
the snapshot is written as soon as the list is read, so the next start wouldn't see the
change again, and the worker's queue only lives in memory. Every change whose job hasn't
ended is also kept in the store (`PENDING_KEY`) and re-queued at start when the app is
still installed at that version (seen on the user's box 2026-11-11: an update was noticed
7 minutes before a rebuild, and nothing said whether its sniff had finished).

Age-out: scans of apps that aren't installed are deleted after `AGE_OUT_DAYS`; a scan of
anything installed (at any version) is never deleted, and nothing is deleted while the
installed list can't be read.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from sniff_test import readings, shown, supervisor
from sniff_test.diff import HEADLINE_RANK, what_sentence
from sniff_test.diff import diff as diff_reports
from sniff_test.store import Store, StoreError
from sniff_test.supervisor import Installed, SupervisorError

SNAPSHOT_KEY = "installed_snapshot"  # settings: the installed list as last seen
LOG_KEY = "auto_log"  # settings: recent auto-sniffs (bounded)
PENDING_KEY = "auto_pending"  # settings: changes whose auto job hasn't ended (survives a restart)
AGE_OUT_DAYS = 7
POLL = 600  # seconds between fallback reads of the installed list
SWEEP_EVERY = 24 * 3600
RECHECK_EVERY = 24 * 3600  # a stored scan's package advisories are asked again this often
RECHECK_RETRY = 3600  # ...and this soon after a re-check that couldn't reach OSV
RECHECK_PASS = 3600  # how often the watcher looks for scans that are due
SETTLE = 3  # seconds after the Marketplace says an install ended, before the list is read
_LOG_KEPT = 20
_PENDING_KEPT = 20
_RECONNECT = 10  # seconds; doubles up to POLL while the subscription keeps failing

_KIND = {"integration": "Integration", "card": "Card", "plugin": "Card"}
_GROUP = {  # diff.py's summary buckets, in fixed plain words (singular, plural)
    "findings": ("finding", "findings"),
    "flows": ("data flow", "data flows"),
    "data": ("type of private data it reads", "types of private data it reads"),
    "hosts": ("site", "sites"),
    "packages": ("package", "packages"),
    "hooks": ("way it plugs into Home Assistant", "ways it plugs into Home Assistant"),
    "repo": ("publisher or repository change", "publisher or repository changes"),
    "coverage": ("change in what Barkley could check", "changes in what Barkley could check"),
}
_NO_SIGN = {"repo", "coverage"}  # already say "change"
_SIGN = {"+": "new", "-": "removed", "~": "changed"}

InstalledFn = Callable[[], tuple[list[Installed], dict[str, int]]]


@dataclass(frozen=True, slots=True)
class Change:
    action: str  # install | update | available (an update the Marketplace offers)
    repo: str
    kind: str
    version: str  # what landed; for "available", the offered version
    previous: str | None = None  # the version before; for "available", the installed one
    # (0.15) an update already offered when the app was installed: its notification gets
    # its own id, so it doesn't replace the install's (the installed version is what runs)
    after_install: bool = False


def _now_iso(now: float) -> str:
    return datetime.fromtimestamp(now, UTC).isoformat(timespec="seconds")


def _did(c: Change) -> str:
    if c.action == "available":
        return f"has an update waiting {c.previous} → {c.version}"
    return f"updated {c.previous} → {c.version}" if c.previous else f"installed {c.version}"


def snapshot_changes(old: dict[str, Any] | None, new: dict[str, Any]) -> list[Change]:
    """Installs, updates and newly offered updates between two snapshots
    ({lower repo: {repo, kind, version, available}}). An offered update ("available",
    user request 2026-11-12) is sniffed before it is installed, so the heads-up comes
    first; a snapshot from before 0.7.8 has no `available`, so every update waiting at that
    moment counts as newly offered once."""
    if old is None:
        return []
    out = []
    for key, cur in new.items():
        prev = old.get(key)
        offered = cur.get("available") or ""
        if not isinstance(prev, dict):
            out.append(Change("install", cur["repo"], cur["kind"], cur["version"]))
            # (0.15, seen on his box 2026-11-23) an older version installed on purpose
            # with an update already waiting: the offer is sniffed too. Before, the
            # snapshot kept the offer, so no later check saw it as new.
            if offered and offered != cur["version"]:
                out.append(Change("available", cur["repo"], cur["kind"], offered,
                                  cur["version"], after_install=True))  # fmt: skip
            continue
        if prev.get("version") != cur["version"]:
            out.append(Change("update", cur["repo"], cur["kind"], cur["version"],
                              str(prev.get("version") or "")))  # fmt: skip
        if offered and offered != cur["version"] and offered != (prev.get("available") or ""):
            out.append(Change("available", cur["repo"], cur["kind"], offered, cur["version"]))
    return out


def snapshot_of(items: Iterable[Installed]) -> dict[str, dict[str, str]]:
    return {
        # (0.15, #27) an offer counts only when it's newer (Installed.update): on a
        # pre-release track the older stable release isn't one
        it.repo.lower(): {"repo": it.repo, "kind": it.kind, "version": it.installed,
                          "available": it.available
                          if it.update or it.available == it.installed else ""}
        for it in items
    }  # fmt: skip


def matters(signal: str, data: dict[str, Any]) -> bool:
    """Which events make the watcher read the list again: an install that ended (an
    update is an install too), or an uninstall. The Marketplace's own refreshes send
    `action: update` for every installed repo, so those are ignored."""
    if signal == supervisor.SIGNAL_INSTALL_PROGRESS:
        return data.get("progress") is False
    if signal == supervisor.SIGNAL_REPOSITORY:
        return data.get("action") == "uninstall"
    return False


def change_summary(d: dict[str, Any]) -> str:
    """Headline changes of an update diff as counts per group, in fixed words."""
    counts: dict[tuple[str, str], int] = {}
    for c in d.get("changes", []):
        if c.get("rank", 0) < HEADLINE_RANK:
            continue
        group = str(c.get("group"))
        sign = "" if group in _NO_SIGN else _SIGN.get(str(c.get("sign")), "changed")
        counts[(sign, group)] = counts.get((sign, group), 0) + 1
    parts = []
    for (sign, group), n in counts.items():
        one, many = _GROUP.get(group, ("change", "changes"))
        parts.append(f"{n} {sign + ' ' if sign else ''}{one if n == 1 else many}")
    return ", ".join(parts)


# (preview) a stoplight per reading (his decision 2026-11-20): none/Low green, possible/
# Medium yellow, found/High red
_LIGHT = {"none": "🟢", "low": "🟢", "possible": "🟡", "medium": "🟡", "found": "🔴",
          "high": "🔴"}  # fmt: skip
_T_WORDS = {"none": "none", "possible": "possible", "found": "found"}


_LEVELS = {"low": 0, "medium": 1, "high": 2}


def worth_notifying(entry: dict[str, Any], when: str) -> bool:
    """(0.15, #29) Settings → Notify when. A sniff that didn't finish always notifies,
    and so does any sign of malicious behavior; otherwise Exposure must reach the level."""
    if when not in ("medium", "high", "threat") or not entry.get("complete", True):
        return True
    rd = entry.get("readings") or {}
    if rd.get("threat_level") in ("possible", "found"):
        return True
    if when == "threat":
        return False
    return _LEVELS.get(str(rd.get("exposure_level")), 0) >= _LEVELS[when]


def readings_line(rd: dict[str, Any], was: dict[str, Any] | None = None) -> str:
    """'🟢 Threat: none · 🟡 Exposure: medium (4.5, was 1.25)': fixed words and numbers.
    (his call 2026-11-25) An Exposure of 0 that didn't change has no number: "low" says it."""
    t, x = str(rd.get("threat_level")), str(rd.get("exposure_level"))
    num = _num(rd.get("exposure"))
    if was is not None and _num(was.get("exposure")) != num:
        num += f", was {_num(was.get('exposure'))}"
    shown = "" if num == "0" else f" ({num})"
    return (f"{_LIGHT.get(t, '🟡')} Threat: {_T_WORDS.get(t, '?')} · "
            f"{_LIGHT.get(x, '🟡')} Exposure: {x if x in _LIGHT else '?'}{shown}")  # fmt: skip


def _num(v: Any) -> str:
    try:
        n = float(v or 0)
    except (TypeError, ValueError):
        return "?"
    return f"{n:.0f}" if n == int(n) else f"{n:.2f}".rstrip("0")


def notification(
    entry: dict[str, Any],
    report: dict[str, Any],
    d: dict[str, Any] | None,
    panel: str,
) -> tuple[str, str, str]:
    """(title, markdown message, plain message) for one auto-sniffed install or update.
    Every piece is validated or fixed text; nothing comes from the scanned repo."""
    ver, prev = entry["version"], entry.get("previous")
    kind = _KIND.get(str(entry.get("kind")), "Project")
    offered = entry.get("action") == "available"
    if offered:
        did = f"has an update waiting, {prev} to {ver}. Barkley sniffed it before you install it"
        short = "Sniffed before you install it."
    else:
        did = (
            f"was updated from {prev} to {ver}. Barkley sniffed it"
            if prev
            else f"{ver} was installed. Barkley sniffed it"
        )
        short = f"Updated from {prev}." if prev else "Newly installed."
    rd = report.get("readings") or readings.compute(report).to_dict()
    return _readings_notification(entry, report, d, panel, rd, kind, did, offered, short)


def _readings_notification(
    entry: dict[str, Any],
    report: dict[str, Any],
    d: dict[str, Any] | None,
    panel: str,
    rd: dict[str, Any],
    kind: str,
    did: str,
    offered: bool,
    short: str,
) -> tuple[str, str, str]:
    """Counts, readings, fixed phrases and validated names only: never the developer's
    words or AI text. (his call 2026-11-25) The phone push starts with the readings: the
    title already names the app and version, a tap opens Barkley, and a phone cuts the
    body off after a few lines."""
    repo, ver, prev = entry["repo"], entry["version"], entry.get("previous")
    was = entry.get("was_readings") if isinstance(entry.get("was_readings"), dict) else None
    rline = readings_line(rd, was)
    lines = [f"{kind} {repo} {did}. {rline}."]
    if rd.get("threat_level") in ("found", "possible") and rd.get("threat_reason"):
        lines.append(f"It {rd['threat_reason']}.")  # a fixed phrase (readings._THREAT_PHRASE)
    if rd.get("threat_level") == "found":
        lines.append("Remove it, then log out of Home Assistant everywhere.")
    if d is not None:
        summary = change_summary(d)
        lines.append(
            f"Changes in this update: {summary}." if summary
            else f"Nothing important changed since {prev}."
        )  # fmt: skip
        # (0.15, his decision 2026-11-23) what else it changes, as counts only: fixed words,
        # never a name from the scanned code
        what = what_sentence(d.get("what") or [])
        if what:
            lines.append(f"It also {what[0].lower()}{what[1:]}")
    if not report.get("complete", True):
        lines.append("Part of the check didn't finish.")
    ids = entry.get("scan_ids") or []
    where = f"scan @{ids[-1]}" if ids else "the project's page"
    if len(ids) == 2:
        where += f" and what the update changes (@{ids[0]} → @{ids[1]})"
    link = f"[Open Barkley]({panel})" if panel else "Open Barkley from the sidebar"
    if rd.get("threat_level") == "found":
        title = f"Barkley: 🔴 malicious behavior found in {repo} {ver}"
    else:
        title = f"Barkley: {repo} {ver}" + (" (update waiting)" if offered else "")
    plain = " ".join([f"{rline}.", *lines[1:], short])
    return title, "\n\n".join(lines) + f"\n\n{link} to see {where}.", plain


def _package_findings(report: dict[str, Any]) -> dict[tuple[str, str], tuple[str, str]]:
    """(rule, "name@version (ecosystem)") -> (finding id, severity) for osv's findings."""
    out = {}
    for f in report.get("findings", []):
        if f.get("analyzer") == "osv" and f.get("evidence"):
            key = (str(f.get("rule_id")), str(f["evidence"]).split(":", 1)[0])
            out[key] = (str(f.get("id")), str(f.get("severity")))
    return out


def advisory_changes(old: dict[str, Any], new: dict[str, Any]) -> dict[str, int]:
    """What an advisory re-check changed, as counts of packages: newly listed as
    malicious, newly with known vulnerabilities, with different advisories than before,
    and no longer with any."""
    a, b = _package_findings(old), _package_findings(new)
    added = [k for k in b if k not in a]
    return {
        "malicious": sum(1 for rule, _ in added if rule == "dep-malicious"),
        "new": sum(1 for rule, _ in added if rule != "dep-malicious"),
        "changed": sum(1 for k in b if k in a and a[k] != b[k]),
        "gone": sum(1 for k in a if k not in b),
    }


def advisory_summary(n: dict[str, int]) -> str:
    def pk(k: int) -> str:
        return f"{k} package" + ("s" if k != 1 else "")

    parts = []
    if n["malicious"]:
        parts.append(f"{pk(n['malicious'])} now listed as malicious")
    if n["new"]:
        parts.append(f"{pk(n['new'])} now with known vulnerabilities")
    if n["changed"]:
        parts.append(f"{pk(n['changed'])} with different advisories than before")
    if n["gone"]:
        parts.append(f"{pk(n['gone'])} with no advisories any more")
    return ", ".join(parts)


def advisory_notification(
    entry: dict[str, Any], report: dict[str, Any], panel: str
) -> tuple[str, str, str]:
    """(title, markdown, plain) for a stored scan whose package advisories changed.
    Counts, readings and validated names only: package names come from the scanned repo's
    lockfile and advisory text from OSV, so neither is ever put in a notification."""
    repo, ver = entry["repo"], entry["version"]
    kind = _KIND.get(str(entry.get("kind")), "Project")
    rd = report.get("readings") or readings.compute(report).to_dict()
    was = entry.get("was_readings") if isinstance(entry.get("was_readings"), dict) else None
    lines = []
    if entry.get("malicious"):
        lines.append(f"A package this {kind.lower()} uses is now listed as malicious.")
    lines.append(
        f"The known security advisories for the packages {kind.lower()} {repo} {ver} uses "
        f"have changed since Barkley sniffed it. {readings_line(rd, was)}."
    )
    if entry.get("changes"):
        lines.append(f"What changed: {entry['changes']}.")
    lines.append("Barkley didn't scan its code again. It only looked up its packages again.")
    # the phone push: the readings first, no name (the title has it)
    phone = [
        *lines[: 1 if entry.get("malicious") else 0],
        f"{readings_line(rd, was)}.",
        "The known security advisories for its packages have changed.",
        *[x for x in lines if x.startswith("What changed:")],
        lines[-1],
    ]
    ids = entry.get("scan_ids") or []
    where = (
        f"scan @{ids[-1]} and what changed (@{ids[0]} → @{ids[-1]})"
        if len(ids) == 2
        else "the project"
    )
    link = f"[Open Barkley]({panel})" if panel else "Open Barkley from the sidebar"
    title = f"Barkley: {repo} {ver} (advisories changed)"
    plain = " ".join(phone)
    return title, "\n\n".join(lines) + f"\n\n{link} to see {where}.", plain


class Watcher:
    """The auto-sniff thread; also the panel's settings for it (store settings win over
    the app options, like the AI entity)."""

    def __init__(
        self,
        store: Store,
        worker: Any,
        installed_fn: InstalledFn,
        *,
        subscribe_fn: Callable[[], Any] | None = None,
        notify_fn: Callable[[str, str, str], None] | None = None,
        notify_service_fn: Callable[[str, str, str, str], None] | None = None,
        targets_fn: Callable[[], list[str]] | None = None,
        slug_fn: Callable[[], str] | None = None,
        panel_url: str = "",
        enabled: bool = True,
        notify_target: str = "",
        sleep_fn: Callable[[float], None] = time.sleep,
        now_fn: Callable[[], float] = time.time,
        poll: float = POLL,
        settle: float = SETTLE,
        age_out_days: float = AGE_OUT_DAYS,
    ):
        self.store = store
        # (0.14.0) the report as the panel shows it (the scoring settings, the readings);
        # set by server.serve
        self.view_fn: Callable[[dict[str, Any]], dict[str, Any]] = shown.view
        self.notify_when_fn: Callable[[], str] = lambda: "all"  # (0.15, #29) Notify when
        # (0.15) Versions kept per installed app (settings.keep_versions); 0: all of them
        self.keep_versions_fn: Callable[[], int] = lambda: 0
        self.worker = worker
        self.installed_fn = installed_fn
        self.subscribe_fn = subscribe_fn
        self.notify_fn = notify_fn
        self.notify_service_fn = notify_service_fn
        self.targets_fn = targets_fn
        self.slug_fn = slug_fn
        self.panel_url = panel_url  # standalone: Barkley's own URL (no app page in HA)
        self.sleep_fn = sleep_fn
        self.now_fn = now_fn
        self.poll = poll
        self.settle = settle
        self.age_out_days = age_out_days
        stored = store.setting("auto_scan")
        self.enabled = stored == "on" if stored in ("on", "off") else bool(enabled)
        stored_target = store.setting("notify_target")
        if stored_target is not None:  # "none" = bell only, chosen in the panel
            notify_target = "" if stored_target == "none" else stored_target
        self.notify_target = notify_target if supervisor.notify_target_ok(notify_target) else ""
        # (0.15, #29) Send notifications to: the bell can be left out (a notify service
        # only), and with no service either, notifications are disabled
        self.notify_bell = store.setting("notify_bell") != "off"
        self.mode = "not started"
        self.error = ""
        # (0.15) standalone: set when Barkley gets its Home Assistant token, so a
        # subscription that failed for want of one is tried again now, not up to `poll`
        # seconds later (retry_now)
        self.wake = threading.Event()
        self.since = 0.0
        self.last_check = 0.0
        self.last_sweep = 0.0
        self.last_recheck = 0.0
        self.rechecked = 0  # advisory re-checks that ended, and how many found a change
        self.recheck_changes = 0
        self._rechecks: dict[int, dict[str, str]] = {}  # job id -> repo, kind, version
        self.last_event = ""
        self.events_seen = 0
        self.swept = 0
        self.last_test = ""
        self._slug: str | None = None
        self._targets: tuple[float, list[str], str] = (0.0, [], "")
        self._pending: dict[int, Change] = {}
        # The panel's copy of the installed list is refreshed from every read here, so a
        # just-installed app moves into the grid at once (set by `server.serve`).
        self.on_list: Callable[[list[Installed], dict[str, int]], None] | None = None
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.stop = threading.Event()  # tests and shutdown: end `run_forever`

    # --- settings (the panel) ----------------------------------------------------------

    def set_enabled(self, on: bool) -> None:
        self.enabled = on
        self.store.set_setting("auto_scan", "on" if on else "off")
        print(f"auto-sniff: {'on' if on else 'off'} (chosen in the panel)", file=sys.stderr,
              flush=True)  # fmt: skip

    def set_target(self, target: str, bell: bool = True) -> bool:
        """Only a target HA listed can be chosen ("" = no notify service). `bell` False
        leaves the bell out; with no service too, notifications are disabled."""
        if target and (not supervisor.notify_target_ok(target) or target not in self.targets()[0]):
            return False
        self.notify_target = target
        self.notify_bell = bell
        self.store.set_setting("notify_target", target or "none")
        self.store.set_setting("notify_bell", "on" if bell else "off")
        print(f"auto-sniff notifications: {self.channels()} (chosen in the panel)",
              file=sys.stderr, flush=True)  # fmt: skip
        return True

    def channels(self) -> str:
        """Where notifications go, for the log: 'bell', 'bell + notify.x', 'notify.x' or
        'disabled'."""
        out = (["bell"] if self.notify_bell else []) + (
            [f"notify.{self.notify_target}"] if self.notify_target else []
        )
        return " + ".join(out) or "disabled"

    def targets(self, refresh: bool = False) -> tuple[list[str], str]:
        """notify.* targets HA offers, cached 5 minutes."""
        if self.targets_fn is None:
            return [], ""
        fetched, items, err = self._targets
        if refresh or not fetched or self.now_fn() - fetched > 300:
            try:
                items, err = self.targets_fn(), ""
            except SupervisorError as ex:
                items, err = [], str(ex)
            self._targets = (self.now_fn(), items, err)
        return items, err

    def panel_path(self) -> str:
        """`/app/<slug>`: HA's page for this app, "" when unknown. Verified in Core
        2026.11.0: the hassio integration registers a generic `app` panel at `/app`
        and one per app at `/<slug>` (only while "show in sidebar" is on), both rendered
        by the frontend's `ha-panel-app`; the old `/hassio/ingress/<slug>` route is gone
        (it fell through to the default dashboard on the user's box).
        Standalone, it is Barkley's own URL (BARKLEY_URL) instead."""
        if self.panel_url:
            return self.panel_url
        if self._slug is None:
            try:
                self._slug = self.slug_fn() if self.slug_fn else ""
            except SupervisorError as ex:
                print(f"auto-sniff: no panel link in notifications: {ex}", file=sys.stderr)
                self._slug = ""
        return f"/app/{self._slug}" if self._slug else ""

    def log(self) -> list[dict[str, Any]]:
        raw = self.store.setting(LOG_KEY)
        try:
            data = json.loads(raw) if raw else []
        except ValueError:
            return []
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []

    def _log(self, entry: dict[str, Any]) -> None:
        with self._lock:
            data = [entry, *self.log()][:_LOG_KEPT]
            self.store.set_setting(LOG_KEY, json.dumps(data))

    def diagnostics(self) -> tuple[bool, str]:
        """(ok, one line) for the Diagnostics page and the panel."""
        bits = [
            "Auto-sniff is on"
            if self.enabled
            else "Auto-sniff is off. Barkley notices installs and updates but doesn't sniff them"
        ]
        at = f"{_now_iso(self.since)[11:16]} UTC" if self.since else ""
        since = f" since {at}" if at else ""
        how = {
            "subscribed": f"Barkley has listened for Marketplace events{since}",
            "polling (no subscription)": "Barkley couldn't subscribe to Marketplace events, so "
            "it reads the installed list on a timer"
            + (f". Its last subscription started at {at}" if at else ""),
            "polling": f"Barkley reads the installed list on a timer{since}",
            "not started": f"Barkley isn't listening for Marketplace events yet{since}",
        }
        if self.error == supervisor.NOT_SET_UP:  # standalone, before the first-time setup
            how["polling (no subscription)"] = (
                "Auto-sniff starts once Barkley has its own Home Assistant token"
            )
        bits.append(how.get(self.mode, f"Barkley is {self.mode}{since}"))
        if self.last_event:
            bits.append(f"Last Marketplace event: {self.last_event}")
        if self.last_check:
            bits.append(
                f"It read the installed list {int(self.now_fn() - self.last_check) // 60} min ago"
            )
        if self.rechecked:
            n = self.rechecked
            bits.append(
                f"Since it started, it checked the advisories of {n} scan{'s' * (n != 1)} "
                f"again, and {self.recheck_changes} had changed"
            )
        if self.error and self.error != supervisor.NOT_SET_UP:
            bits.append(f"Last error: {self.error[:200]}")
        where = [w for w, on in (("the bell", self.notify_bell),
                                 (f"notify.{self.notify_target}", bool(self.notify_target)))
                 if on]  # fmt: skip
        bits.append(
            "Notifications go to " + " and to ".join(where)
            if where
            else "Notifications are disabled"
        )
        return not self.error, ". ".join(bits)

    # --- the thread --------------------------------------------------------------------

    def retry_now(self) -> None:
        """Barkley has a new Home Assistant token: subscribe again without waiting."""
        self.wake.set()

    def _pause(self, seconds: float) -> bool:
        """Wait `seconds`, or less if retry_now() is called. True when it was."""
        if self.sleep_fn is time.sleep:
            self.wake.wait(seconds)
        else:  # tests pass their own sleep
            self.sleep_fn(seconds)
        woke = self.wake.is_set()
        self.wake.clear()
        return woke

    def start(self) -> threading.Thread:
        self._thread = threading.Thread(target=self.run_forever, name="auto-sniff", daemon=True)
        self._thread.start()
        return self._thread

    def run_forever(self) -> None:  # pragma: no cover - the loop; its parts are tested
        self.check()
        self.resume()
        self.sweep()
        wait = _RECONNECT
        while not self.stop.is_set():
            try:
                wait = self._round(wait)
            except Exception as ex:  # never let the thread die: say why and go on
                self.error = f"{type(ex).__name__}: {ex}"
                print(f"auto-sniff: {self.error}", file=sys.stderr, flush=True)
                self.sleep_fn(wait)
                wait = min(wait * 2, self.poll)

    def _round(self, wait: float) -> float:  # pragma: no cover - the loop; parts are tested
        """One subscription (or one polling wait); returns the next reconnect wait."""
        sub = None
        if self.subscribe_fn is not None:
            try:
                sub = self.subscribe_fn()
                self.mode, self.error, self.since, wait = "subscribed", "", self.now_fn(), 0.0
                wait = _RECONNECT
                print(
                    "auto-sniff: subscribed to the Marketplace's events "
                    f"({supervisor.SUBSCRIBE}: {', '.join(supervisor.WATCH_SIGNALS)}); the "
                    f"installed list is read again every {self.poll:.0f} s anyway",
                    file=sys.stderr,
                    flush=True,
                )
            except SupervisorError as ex:
                self.mode, self.error = "polling (no subscription)", str(ex)
                print(
                    f"auto-sniff: subscription failed, polling every {self.poll:.0f} s: {ex}",
                    file=sys.stderr,
                    flush=True,
                )
        else:
            self.mode = "polling"
        if sub is None:
            if self._pause(min(wait, self.poll)):
                return _RECONNECT  # a new token: subscribe now, and back off from the start
            self.tick()
            return min(wait * 2, self.poll)
        try:
            self.watch(sub.events())
        except SupervisorError as ex:
            self.error = str(ex)
            print(f"auto-sniff: subscription ended: {ex}", file=sys.stderr, flush=True)
        finally:
            sub.close()
        self.sleep_fn(wait)
        return min(wait * 2, self.poll)

    def watch(self, events: Iterable[tuple[str, dict[str, Any]] | None]) -> None:
        """Consume one subscription's events; idle ticks poll and sweep."""
        for ev in events:
            if ev is None:
                self.tick()
                continue
            signal, data = ev
            self.events_seen += 1
            repo = str(data.get("repository") or "")[:100]
            what = (
                data.get("progress")
                if signal == supervisor.SIGNAL_INSTALL_PROGRESS
                else (data.get("action"))
            )
            self.last_event = f"{signal.removeprefix('marketplace_')} {repo} {what!s:.20}".strip()
            if matters(signal, data):
                self.sleep_fn(self.settle)
                self.check()

    def tick(self) -> None:
        now = self.now_fn()
        if now - self.last_check >= self.poll:
            self.check()
        if now - self.last_sweep >= SWEEP_EVERY:
            self.sweep()
        if self.enabled and now - self.last_recheck >= RECHECK_PASS:
            self.recheck_due()

    # --- the work ----------------------------------------------------------------------

    def _snapshot(self) -> dict[str, Any] | None:
        raw = self.store.setting(SNAPSHOT_KEY)
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def check(self) -> list[Change]:
        """Read the installed list, compare with the snapshot, queue scans for what changed."""
        try:
            items, other = self.installed_fn()
        except SupervisorError as ex:
            self.error = str(ex)
            return []
        self.error = ""
        self.last_check = self.now_fn()
        if self.on_list is not None:
            self.on_list(items, other)
        new = snapshot_of(items)
        with self._lock:
            old = self._snapshot()
            self.store.set_setting(SNAPSHOT_KEY, json.dumps(new))
        if old is None:  # first run: remember what's there; the panel's button scans it
            print(f"auto-sniff: watching {len(new)} installed integration(s)/card(s)",
                  file=sys.stderr, flush=True)  # fmt: skip
            return []
        changes = snapshot_changes(old, new)
        for c in changes:
            self._handle(c)
        return changes

    def recheck_due(self) -> int:
        """Queue an advisory re-check (recheck.py) for the stored scan of every installed
        version, and of every update waiting, whose advisories were last asked about a
        day ago or more. Reads the snapshot, not the Marketplace; asks GitHub nothing."""
        now = self.now_fn()
        self.last_recheck = now
        snap = self._snapshot() or {}
        if not snap:
            return 0
        checks, have = self.store.rechecks(), self.store.has_inputs()
        ha = self.worker.ha_fn()
        n = 0
        for cur in snap.values():
            if not isinstance(cur, dict) or not cur.get("repo"):
                continue
            repo = str(cur["repo"])
            for ver in dict.fromkeys([cur.get("version"), cur.get("available")]):
                if not ver:
                    continue
                row = self.store.find(
                    repo, str(ver), exposure=self.worker.exposure,
                    tool_version=self.worker.tool_version, ha_version=ha,
                )  # fmt: skip
                if row is None or row.id not in have:
                    continue
                last, result = checks.get(row.id, (row.scanned_at, ""))
                try:
                    age = now - datetime.fromisoformat(last).timestamp()
                except ValueError:
                    age = RECHECK_EVERY
                if age < (RECHECK_RETRY if result.startswith("failed") else RECHECK_EVERY):
                    continue
                if self._active(repo, str(ver)):
                    continue
                with self._lock:  # held across submit: see _queue
                    job = self.worker.submit("recheck", repo, str(ver), scan=row.id)
                    self._rechecks[job.id] = {
                        "repo": repo, "kind": str(cur.get("kind") or ""), "version": str(ver),
                    }  # fmt: skip
                n += 1
        return n

    def _recheck_done(self, job: Any, info: dict[str, str]) -> None:
        """A daily advisory re-check ended: one log line always; a notification and an
        entry in the recent list only when the advisories changed."""
        repo, ver = info["repo"], info["version"]
        ids = " → ".join(f"@{i}" for i in job.scan_ids) or "no scan"
        if job.state != "done":
            print(f"auto-sniff: advisories of {repo} {ver} not re-checked ({job.state}: "
                  f"{str(job.message)[:200]}); {ids}", file=sys.stderr, flush=True)  # fmt: skip
            return
        self.rechecked += 1
        if len(job.scan_ids) != 2:
            print(f"auto-sniff: advisories of {repo} {ver}: {str(job.message)[:100]}; {ids}",
                  file=sys.stderr, flush=True)  # fmt: skip
            return
        self.recheck_changes += 1
        try:
            old, new = (self.store.report(i) for i in job.scan_ids)
        except StoreError as ex:
            print(f"auto-sniff: advisories of {repo} {ver} changed, but {ex}", file=sys.stderr,
                  flush=True)  # fmt: skip
            return
        counts = advisory_changes(old, new)
        shown = self.view_fn(new)
        entry = {
            "when": _now_iso(self.now_fn()),
            "action": "advisories",
            "repo": repo,
            "kind": info["kind"],
            "version": ver,
            "previous": None,
            "state": job.state,
            "message": str(job.message)[:300],
            "scan_ids": list(job.scan_ids),
            "readings": shown.get("readings"),
            "was_readings": self.view_fn(old).get("readings"),
            "complete": bool(shown.get("complete", True)),
            "changes": advisory_summary(counts),
            "malicious": counts["malicious"],
        }
        self._log(entry)
        title, md, plain = advisory_notification(entry, shown, self.panel_path())
        err = self._notify(title, md, plain, f"barkley_{repo.lower()}")
        sent = self._sent(err)
        now = readings_line(entry.get("readings") or {}, entry.get("was_readings"))
        print(f"auto-sniff: advisories of {repo} {ver} changed: {now}, {entry['changes']}; "
              f"{ids}; {sent}", file=sys.stderr, flush=True)  # fmt: skip

    def _active(self, repo: str, ref: str) -> bool:
        return any(
            j.repo.lower() == repo.lower() and j.ref == ref
            and j.state in ("queued", "running", "waiting")
            for j in list(self.worker.jobs)
        )  # fmt: skip

    def _handle(self, c: Change) -> None:
        did = _did(c)
        print(f"auto-sniff: {c.repo} {did}" + ("" if self.enabled else " (auto-sniff is off)"),
              file=sys.stderr, flush=True)  # fmt: skip
        if not self.enabled:
            self._log(self._entry(c, state="noticed", message="auto-sniff is off"))
            return
        self._queue(c)

    def _queue(self, c: Change) -> bool:
        """One auto job per change; the change is remembered until the job ends."""
        if self._active(c.repo, c.version):
            return False
        self._remember(c)
        # the lock is held across submit: a job can end before submit returns (a version
        # already in the store takes no time), and on_job_done, which takes the same lock,
        # must find it here. Otherwise its notification and log entry are lost, and the
        # change stays in the pending list until a restart sniffs it again. submit never
        # takes this lock.
        with self._lock:
            job = self.worker.submit("auto", c.repo, c.version, prev=c.previous)
            self._pending[job.id] = c
        return True

    # --- changes whose job hasn't ended, kept across restarts ----------------------------

    def pending(self) -> list[Change]:
        raw = self.store.setting(PENDING_KEY)
        try:
            data = json.loads(raw) if raw else []
        except ValueError:
            return []
        out = []
        for x in data if isinstance(data, list) else []:
            if isinstance(x, dict) and all(isinstance(x.get(k), str) for k in ("repo", "version")):
                out.append(Change(str(x.get("action") or "install"), x["repo"],
                                  str(x.get("kind") or ""), x["version"],
                                  str(x["previous"]) if x.get("previous") else None,
                                  after_install=x.get("after_install") is True))  # fmt: skip
        return out

    def _save_pending(self, items: list[Change]) -> None:
        self.store.set_setting(PENDING_KEY, json.dumps([asdict(c) for c in items[-_PENDING_KEPT:]]))

    def _remember(self, c: Change) -> None:
        with self._lock:
            self._save_pending([*self._without(c), c])

    def _forget(self, c: Change) -> None:
        with self._lock:
            self._save_pending(self._without(c))

    def _without(self, c: Change) -> list[Change]:
        return [
            x for x in self.pending()
            if not (x.repo.lower() == c.repo.lower() and x.version == c.version)
        ]  # fmt: skip

    def resume(self) -> list[Change]:
        """Re-queue the sniffs a restart interrupted (call after the first `check`, so the
        snapshot is fresh). A change is dropped when the app is no longer installed at that
        version (a newer version was found by `check`, or it was uninstalled) or when
        auto-sniff is off. A scan that did finish before the restart is reused by the job,
        so at worst the notification is repeated."""
        items = self.pending()
        if not items:
            return []
        snap = self._snapshot() or {}
        with self._lock:
            self._save_pending([])
        # Anything this process already queued (by `check`, a moment ago) is not a leftover,
        # even when its job has finished and its on-done hook hasn't cleared it yet.
        queued = {(j.repo.lower(), j.ref) for j in list(self.worker.jobs)}
        out = []
        for c in items:
            if (c.repo.lower(), c.version) in queued:
                continue
            cur = snap.get(c.repo.lower())
            still = isinstance(cur, dict) and (
                cur.get("available") == c.version and cur.get("version") == c.previous
                if c.action == "available"
                else cur.get("version") == c.version
            )
            if not self.enabled or not still:
                print(f"auto-sniff: dropping the sniff of {c.repo} {c.version} that a restart "
                      "interrupted: no longer installed at that version"
                      + ("" if self.enabled else " (auto-sniff is off)"),
                      file=sys.stderr, flush=True)  # fmt: skip
                continue
            print(f"auto-sniff: {c.repo} {c.version}: sniffing again, a restart interrupted it",
                  file=sys.stderr, flush=True)  # fmt: skip
            if self._queue(c):
                out.append(c)
        return out

    def _entry(self, c: Change, **extra: Any) -> dict[str, Any]:
        return {
            "when": _now_iso(self.now_fn()),
            "action": c.action,
            "repo": c.repo,
            "kind": c.kind,
            "version": c.version,
            "previous": c.previous,
            **extra,
        }

    def on_job_done(self, job: Any) -> None:
        """Worker hook: record the outcome of an auto job and notify."""
        with self._lock:
            info = self._rechecks.pop(job.id, None)
            c = self._pending.pop(job.id, None)
        if info is not None:
            return self._recheck_done(job, info)
        if c is None:
            return
        self._forget(c)
        entry = self._entry(c, state=job.state, message=str(job.message)[:300],
                            scan_ids=list(job.scan_ids))  # fmt: skip
        report = d = None
        if job.state == "done" and job.scan_ids:
            try:
                report = self.store.report(job.scan_ids[-1])
                if len(job.scan_ids) == 2:
                    old = self.store.report(job.scan_ids[0])
                    d = diff_reports(old, report)
                    was = self.view_fn(old).get("readings")  # for "was 1.25"
                    if was:
                        entry["was_readings"] = was
                # the report as the panel shows it, with its readings
                # (the diff above compares the stored reports)
                report = self.view_fn(report)
            except StoreError as ex:
                entry["state"], entry["message"] = "failed", str(ex)
                report = None
        if report is not None:
            entry["readings"] = report.get("readings")
            entry["complete"] = bool(report.get("complete", True))
            entry["changes"] = change_summary(d) if d is not None else ""
        self._log(entry)
        if report is not None and not worth_notifying(entry, self.notify_when_fn()):
            rd = entry.get("readings") or {}
            print(f"auto-sniff: {c.repo} {c.version} sniffed: {readings_line(rd)}; not notified "
                  "(Notify when in Settings)", file=sys.stderr, flush=True)  # fmt: skip
            return
        if report is not None:
            title, md, plain = notification(entry, report, d, self.panel_path())
        else:
            if c.action == "available":
                did = f"the offered update {c.version}"
            else:
                did = f"the update to {c.version}" if c.previous else f"version {c.version}"
            title = f"Barkley: {c.repo} {c.version}"
            md = plain = (
                f"Barkley couldn't sniff {did} of {c.repo} ({job.state}: "
                f"{str(job.message)[:200]}). Open Barkley to try again."
            )
        nid = f"barkley_{c.repo.lower()}" + ("_update" if c.after_install else "")
        err = self._notify(title, md, plain, nid)
        # One line per outcome in the app's log (a finished job printed nothing before, so
        # the log on the user's box couldn't say whether a sniff ended before a rebuild).
        ver = f"{c.previous} → {c.version}" if c.previous else c.version
        if c.action == "available":
            ver += " (update waiting)"
        ids = " → ".join(f"@{i}" for i in job.scan_ids) or "no scan"
        if report is not None:
            rd = entry.get("readings") or {}
            what = f"sniffed: {readings_line(rd)}" if rd else "sniffed"
            if entry.get("changes"):
                what += f", {entry['changes']}"
            if not entry.get("complete", True):
                what += " (incomplete)"
        else:
            what = f"{entry['state']}: {entry['message'][:200]}"
        sent = self._sent(err)
        print(f"auto-sniff: {c.repo} {ver} {what}; {ids}; {sent}", file=sys.stderr, flush=True)

    def _sent(self, err: str) -> str:
        if err:
            return f"notification failed: {err}"
        where = self.channels()
        return (
            "not notified (notifications disabled in Settings)"
            if where == "disabled"
            else (f"notified {where}")
        )

    def _notify(self, title: str, md: str, plain: str, nid: str) -> str:
        """The chosen channels; errors are logged and returned, never raised into the
        worker. Nothing is sent when notifications are disabled."""
        errors = []
        nid = "".join(ch if ch.isalnum() else "_" for ch in nid)[:100]
        if self.notify_bell and self.notify_fn is not None:
            try:
                self.notify_fn(title, md, nid)
            except SupervisorError as ex:
                errors.append(str(ex))
        if self.notify_target and self.notify_service_fn is not None:
            try:
                self.notify_service_fn(self.notify_target, title, plain, self.panel_path())
            except SupervisorError as ex:
                errors.append(str(ex))
        for err in errors:
            print(f"auto-sniff: notification failed: {err}", file=sys.stderr, flush=True)
        return "; ".join(errors)

    def notify_test(self) -> str:
        """The panel's test button: a real notification through both channels."""
        md = (
            "This is a test. When Barkley sniffs an install or update, it tells you the project, "
            "its version, its two readings, what to check and, for an update, what "
            "changed. "
            + (f"[Open Barkley]({self.panel_path()})" if self.panel_path() else "Open Barkley")
        )
        plain = "This is a test. When Barkley sniffs an install or update, it tells you here."
        if self.channels() == "disabled":
            self.last_test = "Notifications are disabled, so nothing was sent."
            return ""
        err = self._notify("Barkley: test notification", md, plain, "barkley_test")
        self.last_test = err or f"Test notification sent at {_now_iso(self.now_fn())[11:16]} UTC."
        return err

    def sweep(self) -> int:
        """Delete scans of apps that aren't installed once they're `age_out_days` old,
        then older versions' scans past "Versions kept" (_trim_versions), then compact the
        store if a quarter of it is free pages (Store.compact). Returns how many scans
        were deleted."""
        try:
            items, _other = self.installed_fn()
        except SupervisorError:
            return 0  # the list is unknown: nothing is deleted
        self.last_sweep = self.now_fn()
        installed = {it.repo.lower() for it in items}
        busy = {
            j.repo.lower() for j in list(self.worker.jobs)
            if j.state in ("queued", "running", "waiting")
        }  # fmt: skip
        cutoff = self.now_fn() - self.age_out_days * 86400
        n = 0
        for r in self.store.history(limit=100000):
            if not r.repo or r.repo.lower() in installed or r.repo.lower() in busy:
                continue
            try:
                when = datetime.fromisoformat(r.scanned_at).timestamp()
            except ValueError:
                continue
            if when < cutoff and self.store.delete(r.id):
                n += 1
        if n:
            print(
                f"auto-sniff: deleted {n} scan(s) of projects that aren't installed "
                f"(older than {self.age_out_days:g} days)",
                file=sys.stderr,
                flush=True,
            )
        self.swept += n
        self._drop_old_sources(items)
        trimmed = self._trim_versions(items, busy)
        if trimmed:
            print(
                f"auto-sniff: deleted {trimmed} scan(s) of older versions of installed projects "
                f"(keeping the last {self.keep_versions_fn()} versions)",
                file=sys.stderr,
                flush=True,
            )
        self.swept += trimmed
        try:
            if self.store.compact():
                print("auto-sniff: compacted the scan store", file=sys.stderr, flush=True)
        except sqlite3.Error as e:
            print(f"auto-sniff: couldn't compact the scan store ({type(e).__name__})",
                  file=sys.stderr, flush=True)  # fmt: skip
        return n + trimmed

    def _trim_versions(self, items: list[Installed], busy: set[str]) -> int:
        """(0.15, his decision 2026-11-25) With "Versions kept" set, an installed app keeps
        the scans of its newest N versions (newest scan first), its installed version and
        a waiting update; the older versions' scans are deleted. Every scan of a kept
        version stays (re-sniffs, advisory re-checks). An app with a job queued or running
        is left alone, and so is a scan with no version."""
        keep_n = self.keep_versions_fn()
        if keep_n <= 0:
            return 0
        pinned = {it.repo.lower(): {it.installed, it.available} for it in items}
        refs: dict[str, list[str]] = {}
        rows = []
        for r in self.store.history(limit=100000):  # newest first
            repo = (r.repo or "").lower()
            if repo not in pinned or repo in busy or not r.ref:
                continue
            seen = refs.setdefault(repo, [])
            if r.ref not in seen:
                seen.append(r.ref)
            rows.append((repo, r))
        n = 0
        for repo, r in rows:
            if r.ref in pinned[repo] or r.ref in refs[repo][:keep_n]:
                continue
            if self.store.delete(r.id):
                n += 1
        return n

    def _drop_old_sources(self, items: list[Installed]) -> None:
        """(0.11.0) The stored code of an installed app is kept for the installed version
        and a waiting update only; older versions' scans stay, their code goes. Scans of
        apps that aren't installed keep theirs until the age-out above deletes them."""
        keep = {it.repo.lower(): {it.installed, it.available} for it in items}
        for sid, repo, ref in self.store.source_scans():
            versions = keep.get((repo or "").lower())
            if versions is not None and ref not in versions:
                self.store.drop_source(sid)
