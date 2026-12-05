"""Which install rules a Home Assistant version follows. A leaf: no Barkley imports, so
the store can use it.

(0.15.1) Home Assistant 2026.12 installs a dashboard card from `<card file minus .js>.zip`
in its release when there is one (Core `marketplace/repositories/plugin.py`, #191766).
Older versions copy that ZIP in as a file and install the release's other files.
"""

from __future__ import annotations

import re

ZIP_CARDS_FROM = (2026, 12)


def zip_cards(ha_version: str | None) -> bool:
    """Whether this Home Assistant version installs a card from its release's ZIP. An
    unknown version gets the newest rules."""
    m = re.match(r"(\d{4})\.(\d{1,2})(?!\d)", ha_version or "")
    return not m or (int(m[1]), int(m[2])) >= ZIP_CARDS_FROM
