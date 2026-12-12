"""Validate data/news.json before it is committed. Exits non-zero on any problem."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pulse_config import category_names, cve_enabled, load_config, min_cvss  # noqa: E402

CONFIG = load_config()

PATH = "data/news.json"
REQUIRED = {"id", "headline", "category", "sourceName", "sourceUrl", "date", "summary", "takeaway"}
CATEGORIES = category_names(CONFIG)
CVE_ENABLED = cve_enabled(CONFIG)
MIN_CVSS = min_cvss(CONFIG)
SEVERITIES = {"Critical Patch", "Major Release", "Feature Update", "Industry Trend"}


def fail(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    try:
        with open(PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        fail(f"cannot read {PATH}: {exc}")

    if not isinstance(data, list) or not data:
        fail(f"{PATH} must be a non-empty JSON list.")

    seen = set()
    for idx, item in enumerate(data):
        if not isinstance(item, dict):
            fail(f"entry {idx} is not an object.")
        missing = REQUIRED - item.keys()
        if missing:
            fail(f"entry {idx} ({item.get('id')}) missing fields: {sorted(missing)}")
        if item["id"] in seen:
            fail(f"duplicate id {item['id']} at index {idx}.")
        seen.add(item["id"])
        if item["category"] not in CATEGORIES:
            fail(f"entry {idx} has unknown category {item['category']!r}.")
        if item.get("severity") not in SEVERITIES:
            fail(f"entry {idx} has unknown severity {item.get('severity')!r}.")
        if not str(item["sourceUrl"]).startswith(("http://", "https://")):
            fail(f"entry {idx} has a non-http(s) sourceUrl: {item['sourceUrl']!r}.")
        if not (isinstance(item["date"], str) and len(item["date"]) >= 10):
            fail(f"entry {idx} has an invalid date: {item['date']!r}.")
        if item.get("cveId") is not None:
            if not CVE_ENABLED:
                fail(f"entry {idx} has a cveId but CVE collection is disabled in config/domain.json.")
            score = item.get("cvssScore")
            if not isinstance(score, (int, float)) or float(score) <= MIN_CVSS:
                fail(f"{item['cveId']} at index {idx} violates the CVSS > {MIN_CVSS} rule (score={score}).")

    print(f"Validation passed: {len(data)} entries verified in {PATH}.")


if __name__ == "__main__":
    main()
