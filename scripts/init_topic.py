"""Initialise a topic repository created from this template (used by the pulse-forge skill).

Run once after writing config/domain.json in a fresh copy of the template:

    python scripts/init_topic.py

It validates the config, resets the data files, renames the workflow, and rewrites the
README/package metadata so nothing from the original topic leaks into the new repo.
Then run `npm ci && npm run build` to regenerate assets/config.js and dist/index.html.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pulse_config import ConfigError, cve_enabled, load_config, min_cvss  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "update-feed.yml")


def patch_workflow_name(text: str, name: str) -> str:
    """Replaces the top-level `name:` of the workflow file."""
    if "\n" in name or '"' in name:
        raise ValueError("workflow name must be a single line without double quotes")
    new, count = re.subn(r"(?m)^name:.*$", f"name: {name}", text, count=1)
    if count != 1:
        raise ValueError("workflow has no top-level name:")
    return new


def render_readme(cfg: dict) -> str:
    cve = cve_enabled(cfg)
    cats = ", ".join(c["name"] for c in cfg["categories"])
    cve_line = (
        f"- **CVE feed:** NVD + CISA KEV, only CVSS > {min_cvss(cfg)} items, mapped to the domains above.\n"
        if cve else "- **CVE feed:** disabled for this topic (`cve.enabled = false` in `config/domain.json`).\n"
    )
    return f"""# {cfg['name']} (`{cfg['repo']}`)

Automated intelligence dashboard for **{cfg['audience']}**, generated from the InfraPulse template.

- **Domains ({len(cfg['categories'])}):** {cats}
- **Sources:** {len(cfg['sources'])} RSS/Atom feeds listed in `config/domain.json`.
{cve_line}- **Executive Summary:** the workflow asks Gemini for a short summary after each collection run (`scripts/generate_summary.py`).
- **Automation:** `.github/workflows/update-feed.yml` runs every 6 hours: tests, collector, validation, summary, commit.

## Setup checklist

1. Repository must be **Public** (the dashboard reads `raw.githubusercontent.com`).
2. Add the repository secret `GEMINI_API_KEY` (Settings > Secrets and variables > Actions).
   Optional: secret `NVD_API_KEY`, variable `GEMINI_MODEL`.
3. Run the workflow once (Actions > {cfg.get('workflowName', cfg['name'])} > Run workflow).
4. Paste the content of `dist/index.html` into a Google Sites "Embed code" box
   (append `?embed=1` when hosting it elsewhere to drop the header offset).

## Changing topics, sources or domains

Everything topic-specific lives in `config/domain.json`. After editing it:

```
python scripts/pulse_config.py     # validate
npm ci && npm run build            # regenerates assets/config.js and dist/index.html
python -m unittest discover -s tests
```

## Layout

```
config/domain.json      topic definition (single source of truth)
scripts/                collector, validator, summary generator, build
assets/                 dashboard JS/CSS (config.js and tailwind.css are generated)
dist/index.html         self-contained page for embedding
data/                   news.json, summary.json, health.json (written by the workflow)
tests/                  unit tests
```
"""


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main() -> int:
    try:
        cfg = load_config(fresh=True)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if not cfg.get("workflowName") or not cfg.get("pageTitle"):
        print("ERROR: config needs 'workflowName' and 'pageTitle'.", file=sys.stderr)
        return 1

    data = os.path.join(ROOT, "data")
    os.makedirs(data, exist_ok=True)
    _write(os.path.join(data, "news.json"), "[]\n")
    _write(os.path.join(data, "health.json"), "{}\n")
    _write(os.path.join(data, "overrides.json"), "{}\n")
    summary = os.path.join(data, "summary.json")
    if os.path.exists(summary):
        os.remove(summary)

    with open(WORKFLOW, "r", encoding="utf-8") as f:
        wf = f.read()
    _write(WORKFLOW, patch_workflow_name(wf, cfg["workflowName"]))

    pkg_path = os.path.join(ROOT, "package.json")
    pkg = _read_json(pkg_path, {})
    pkg["name"] = cfg["repo"].split("/")[1]
    pkg["description"] = f"{cfg['name']} (static front end)"
    _write(pkg_path, json.dumps(pkg, indent=2) + "\n")

    lock_path = os.path.join(ROOT, "package-lock.json")
    lock = _read_json(lock_path, None)
    if lock:
        lock["name"] = pkg["name"]
        if "" in lock.get("packages", {}):
            lock["packages"][""]["name"] = pkg["name"]
        _write(lock_path, json.dumps(lock, indent=2) + "\n")

    _write(os.path.join(ROOT, "README.md"), render_readme(cfg))
    arch = os.path.join(ROOT, "docs", "ARCHITECTURE.md")
    if os.path.exists(arch):
        os.remove(arch)  # describes the original topic only

    print(f"Initialised '{cfg['name']}' ({cfg['repo']}): data reset, workflow renamed, README rewritten.")
    print("Next: npm ci && npm run build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
