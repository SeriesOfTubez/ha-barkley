# Screenshots

The pictures in `docs/images/` come from Barkley's own made-up test projects
(`tests/fixtures`), never from a real project. `scripts/doc_shots.py` scans nothing itself:
it reads their reports, loads the AI answers in `ai-answers.json`, and renders the panel's
pages light and dark.

`ai-answers.json` holds real answers to Barkley's own requests for those projects, written by
Claude Sonnet 5.5 standing in for the AI Task model a user picks. Each answer goes through
the same checks as on a real box, so only what passes is shown. A user's own model will
answer differently.

To make them again:

    for f in evil_integration evil_card hidden_card clean_integration clean_integration_v2 oauth_redirects petal_garden; do
      uv run sniff-test scan tests/fixtures/$f --ha-version 2026.11.2 --store /tmp/doc-scans.db
    done
    uv run --with playwright python scripts/doc_shots.py --reports /tmp/doc-scans.db \
      --answers docs/screenshots/ai-answers.json --out /tmp/doc-shots --shots
    # then copy the PNGs the docs use into docs/images/

Scan into a store, not with `-o`: since 0.15.1, `scan -o` writes the exported report,
which the panel can't show. Start from a new store file, so each fixture has one scan.

To make the AI answers again (after a change to Barkley's AI requests): build each request
with the code's own `build_request` (`report.ai_context` for the two items, `report.ai_words`
for the developer's words, then `report.ai` with the checked item readings), have the stand-in
model answer each one on its own with nothing else in its context, and write the answers in
this file's shape. Never edit an answer by hand.

Don't add `--offline`: it skips the dependency checks, so every project with requirements
shows as Unfinished. The dependency checks ask PyPI about the test projects' made-up
requirements. Without Chrome, pass Playwright's own browser with `--chromium`.

`disclosure-light.png` and `disclosure-dark.png` are in The page for each integration and card and on the
disclosure.yaml spec page on the website. They show the made-up Petal Garden
(`tests/fixtures/petal_garden`), whose `disclosure.yaml` is the spec's sample with one
planted difference, so the caption in both places says it's made up.
