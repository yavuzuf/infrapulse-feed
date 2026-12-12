"""Check that RSS/Atom feeds work with this collector before adding them to config/domain.json.

    python scripts/check_feeds.py URL [URL ...]      # candidate feeds
    python scripts/check_feeds.py --config           # every source already in config/domain.json
    add --json for machine-readable output

A feed is reported as OK only if the real collector parser (parse_rss_items) yields items from it,
so "OK" means the collector will actually ingest it. Feeds whose newest item is older than
STALE_DAYS are flagged STALE: they parse, but are no longer maintained.
"""
import datetime
import json
import sys

import fetch_infra_news as fin

STALE_DAYS = 60


def check(url: str) -> dict:
    original = fin.fetch_url
    fin.fetch_url = lambda u, timeout=20, **kw: original(u, timeout=timeout, retries=1)  # fail fast on dead URLs
    try:
        fin.RUN_STATS.clear()
        items = fin.parse_rss_items("check", "check", "check", "Independent", url)
        stat = next(iter(fin.RUN_STATS.values()), {"ok": False, "error": "no result"})
    finally:
        fin.fetch_url = original

    result = {"url": url, "status": "DEAD", "items": 0, "newest": None, "ageDays": None, "error": stat.get("error")}
    if not stat.get("ok"):
        return result
    dates = sorted(i["date"] for i in items if i.get("date"))
    result["items"] = len(items)
    if not items:
        result.update(status="EMPTY", error="parsed but no usable entries (need title + http link)")
        return result
    newest = dates[-1] if dates else None
    result["newest"] = newest
    if newest:
        age = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.date.fromisoformat(newest)).days
        result["ageDays"] = age
        result["status"] = "STALE" if age > STALE_DAYS else "OK"
    else:
        result["status"] = "OK"
    return result


def main(argv: list) -> int:
    as_json = "--json" in argv
    args = [a for a in argv if a != "--json"]
    if args == ["--config"]:
        urls = [s["url"] for s in fin.CONFIG["sources"]]
    elif args and not any(a.startswith("--") for a in args):
        urls = args
    else:
        print(__doc__)
        return 2

    results = [check(u) for u in urls]
    if as_json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            extra = f"{r['items']} items, newest {r['newest']} ({r['ageDays']}d)" if r["items"] else (r["error"] or "")
            print(f"{r['status']:<6} {r['url']}  {extra}")
    bad = [r for r in results if r["status"] != "OK"]
    if bad:
        print(f"\n{len(bad)}/{len(results)} feeds not OK", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
