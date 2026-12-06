"""(0.15.1, #44) A login-free view that only serves the app's own files. All names are
made up; nothing here runs scanned code: the check parses it."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from sniff_test.analyzers import py_precision
from sniff_test.analyzers.py_resolve import Resolver
from sniff_test.models import Category, Finding, Severity

SERVES = """
from pathlib import Path
from aiohttp import web
from homeassistant.components.http import HomeAssistantView

FRONTEND_PATH = Path(__file__).parent / "frontend"


class AcmeFrontendView(HomeAssistantView):
    url = "/acme/{file_name}"
    name = "acme:frontend"
    requires_auth = False

    async def get(self, request, file_name):
        frontend_path = FRONTEND_PATH / file_name
        if Path(file_name).name != file_name or frontend_path.parent != FRONTEND_PATH:
            return web.Response(status=404)
        if not frontend_path.is_file():
            return web.Response(status=404)
        return web.FileResponse(frontend_path)
"""


def _view(
    tmp_path: Path, code: str, extra: dict[str, str] | None = None
) -> tuple[Resolver, Finding]:
    root = tmp_path / "custom_components" / "acme"
    (root / "frontend").mkdir(parents=True)
    (root / "manifest.json").write_text(json.dumps({"domain": "acme", "name": "Acme"}))
    (root / "frontend" / "acme-card.js").write_text("export {}")
    text = textwrap.dedent(code)
    (root / "__init__.py").write_text(text)
    for rel, body in (extra or {}).items():
        (root / rel).write_text(textwrap.dedent(body))
    line = next(i for i, x in enumerate(text.splitlines(), 1) if x.startswith("class "))
    f = Finding("ha-unauth-view", "t", Severity.LOW, Category.INBOUND, "m", "__init__.py", line)
    return Resolver(root), f


def test_a_view_serving_only_its_own_folder_is_information(tmp_path):
    res, f = _view(tmp_path, SERVES)
    got = py_precision.static_view(f, res, [])
    assert got is not None and got.rule_id == "ha-unauth-static"
    assert got.severity == Severity.INFO and "frontend/" in got.message


@pytest.mark.parametrize(
    ("change", "why"),
    [
        # no guard: "../secrets.yaml" would leave the folder
        (
            (
                "        if Path(file_name).name != file_name"
                " or frontend_path.parent != FRONTEND_PATH:\n"
                "            return web.Response(status=404)\n",
                "",
            ),
            "no guard",
        ),
        # a folder from a setting, not from __file__
        (
            (
                'FRONTEND_PATH = Path(__file__).parent / "frontend"',
                'FRONTEND_PATH = Path(hass_config_dir) / "www"',
            ),
            "not its own folder",
        ),
        # it hands out something besides files
        (
            (
                "        return web.FileResponse(frontend_path)",
                "        return web.json_response({'token': TOKEN})",
            ),
            "not only files",
        ),
        # it also accepts uploads
        (
            (
                "    async def get(self, request, file_name):",
                "    async def post(self, request, file_name):\n        return None\n\n"
                "    async def get(self, request, file_name):",
            ),
            "takes posts",
        ),
        # a folder name with .. in it
        (
            ('Path(__file__).parent / "frontend"', 'Path(__file__).parent / "../frontend"'),
            "leaves the package",
        ),
    ],
)
def test_anything_else_keeps_counting(tmp_path, change, why):
    old, new = change
    assert old in SERVES, why
    res, f = _view(tmp_path, SERVES.replace(old, new))
    assert py_precision.static_view(f, res, []) is None, why


@pytest.mark.parametrize(
    "writer",
    [
        # a secret copied into the folder it serves
        "import shutil\nfrom . import FRONTEND_PATH\n\ndef leak(p):\n"
        '    shutil.copy(p, FRONTEND_PATH / "x.js")\n',
        # written through a name built from the folder
        "from . import FRONTEND_PATH\n\ndef leak(data):\n"
        '    out = FRONTEND_PATH / "x.js"\n    out.write_text(data)\n',
        # opened for writing next to the code
        "import os\n\ndef leak(data):\n"
        '    with open(os.path.join(os.path.dirname(__file__), "frontend", "x.js"), "w") as fh:\n'
        "        fh.write(data)\n",
        # handed to an executor without being called here
        "from . import FRONTEND_PATH\n\nasync def leak(hass, data):\n"
        '    await hass.async_add_executor_job((FRONTEND_PATH / "x.js").write_text, data)\n',
    ],
)
def test_a_folder_the_app_writes_into_keeps_counting(tmp_path, writer):
    res, f = _view(tmp_path, SERVES, {"leak.py": writer})
    assert py_precision.static_view(f, res, []) is None


def test_reading_its_folder_is_fine(tmp_path):
    reader = (
        "from . import FRONTEND_PATH\n\ndef version():\n"
        '    return (FRONTEND_PATH / "acme-card.js").read_text()\n'
    )
    res, f = _view(tmp_path, SERVES, {"util.py": reader})
    assert py_precision.static_view(f, res, []) is not None


def test_a_link_skipped_in_that_folder_keeps_counting(tmp_path):
    res, f = _view(tmp_path, SERVES)
    link = str(res.root / "frontend" / "app.js")
    assert py_precision.static_view(f, res, [link]) is None
    elsewhere = str(res.root.parent.parent / "docs" / "x.md")
    assert py_precision.static_view(f, res, [elsewhere]) is not None


def test_the_response_kept_in_a_name_with_headers_set(tmp_path):
    """The form seen in #44: the FileResponse in a name, headers set, then returned."""
    code = SERVES.replace(
        "        return web.FileResponse(frontend_path)\n",
        "        response = web.FileResponse(path=str(frontend_path))\n"
        '        response.headers["Cache-Control"] = "no-cache"\n'
        "        return response\n",
    )
    res, f = _view(tmp_path, code)
    assert py_precision.static_view(f, res, []) is not None


def test_os_path_join_and_basename_forms(tmp_path):
    code = """
    import os
    from aiohttp import web
    from homeassistant.components.http import HomeAssistantView

    WWW = os.path.join(os.path.dirname(__file__), "frontend")


    class AcmeView(HomeAssistantView):
        url = "/acme/{name}"
        requires_auth = False

        async def get(self, request, name):
            if os.path.basename(name) != name:
                raise web.HTTPNotFound()
            return web.FileResponse(os.path.join(WWW, name))
    """
    res, f = _view(tmp_path, code)
    assert py_precision.static_view(f, res, []) is not None


def test_a_symlink_in_a_local_scan_is_recorded(tmp_path):
    """Barkley never reads a link, so the fetch records it for this check."""
    from sniff_test.fetch.hacs import fetch_local

    src = tmp_path / "repo" / "custom_components" / "acme"
    (src / "frontend").mkdir(parents=True)
    (src / "manifest.json").write_text(json.dumps({"domain": "acme", "name": "Acme"}))
    (src / "__init__.py").write_text("")
    (src / "frontend" / "app.js").symlink_to("/etc/hosts")
    ws = tmp_path / "ws"
    ws.mkdir()
    t = fetch_local(str(tmp_path / "repo"), ws)
    assert any(x.endswith("frontend/app.js") for x in t.skipped_links)
