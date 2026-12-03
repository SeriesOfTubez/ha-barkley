# Auto-sniff and notifications

Auto-sniff is on by default. Barkley watches the Marketplace and reacts to three things:

- **An install:** it sniffs the version that landed. A stored scan of that exact version
  is reused, for example one you made from search.
- **An update:** it sniffs the new version and shows what changed since the version you
  had.
- **An offered update:** as soon as the Marketplace offers a new version of something
  you have, Barkley sniffs it and tells you what it would change, before you click
  Update. This includes an older version you install on purpose while a newer one
  is offered: both versions are sniffed.

Barkley also reads the installed list every 10 minutes and once at start, so nothing is
missed while it was stopped.

## Read this before you rely on it

**A new integration runs as soon as it is installed.** Home Assistant opens its setup
dialog right after the files land, which loads its code. For a new install, auto-sniff can only report on what you already let in. To check a new integration or card before it runs, [sniff it from search first](Sniff-before-you-install.md). An update's new code waits for
the next restart, so there the sniff and the comparison come before the code runs.

Barkley only reports. It never moves, refuses or blocks a project.

## Notifications

By default every result sends a bell notification in Home Assistant. Settings → Send
notifications to picks where they go: the bell, the bell and a notify service, only the
notify service, or Disabled. With Disabled, auto-sniff still sniffs everything but sends
nothing, which suits you if you keep the bell for things that need attention now.
Settings → Notify when can limit what's sent to Exposure medium or high, Exposure high,
or only signs of malicious behavior. Signs of malicious behavior always notify, and so
does a sniff that didn't finish or couldn't run, unless notifications are disabled.
Every result is still listed under Auto-sniff activity on the Settings page and on the
project's page. A notify service (for example your phone through the companion app) gets
a shorter message: the project and version are in its title, the body starts with the two
readings, and tapping it opens Barkley. **Send a test notification** there sends a sample to what you picked. Recent
auto-sniffs are listed on the Settings page too.

A notification carries:

- the project's `owner/repo` name and version;
- the two readings, each with a colored light: 🟢 for no threat found or Low exposure,
  🟡 for a possible threat or Medium exposure, 🔴 for a found threat or High exposure.
  The Exposure number is given when it isn't 0, and for an update the number before it
  when it changed;
- for a found or possible threat, one fixed sentence saying what it is. For a found
  threat the title says so and the message says: "Remove it, then log out of Home
  Assistant everywhere.";
- for an update, counts of what changed;
- "Part of the check didn't finish." when it didn't;
- a link to open Barkley.

It never contains text from the scanned project (no code, no package names, no README
text) and nothing written by an AI.

## Turning it off

Set Auto-sniff to Off on the Settings page, or use the `auto_scan` option. The Settings
page wins over the option.
