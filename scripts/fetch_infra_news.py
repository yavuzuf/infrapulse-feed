import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from domain_map import map_domain  # noqa: E402

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
# NVD allows 5 requests / 30 s without a key and 50 / 30 s with one.
NVD_DELAY_SECONDS = 0.8 if NVD_API_KEY else 6.5

DATA_PATH = "data/news.json"
HEALTH_PATH = "data/health.json"
OVERRIDES_PATH = "data/overrides.json"
WINDOW_DAYS = 30
PER_FEED_LIMIT = 6
STALE_AFTER_FAILURES = 3

CATEGORIES = {
    "Databases", "Cloud", "Containers", "Middleware", "OS", "Security", "Hardware",
    "AI", "Datacenter", "Storage", "Networking", "Observability", "Backup/DR", "Automation/IaC",
}
SEVERITIES = {"Critical Patch", "Major Release", "Feature Update", "Industry Trend"}

# All 14 InfraOps Domains mapped to authoritative vendor & independent feeds
RSS_SOURCES = [
    # 1. Databases
    ("Databases", "PostgreSQL", "PostgreSQL News", "Vendor", "https://www.postgresql.org/news.rss"),
    ("Databases", "Oracle / DB", "Oracle Database Blog", "Vendor", "https://blogs.oracle.com/database/rss"),
    # 2. Cloud
    ("Cloud", "AWS", "AWS News Blog", "Vendor", "https://aws.amazon.com/blogs/aws/feed/"),
    ("Cloud", "GCP", "Google Cloud Blog", "Vendor", "https://cloudblog.withgoogle.com/rss/"),
    # 3. Containers
    ("Containers", "Kubernetes", "CNCF Blog", "Vendor", "https://www.cncf.io/feed/"),
    ("Containers", "OpenShift / K8s", "The New Stack", "Independent", "https://thenewstack.io/category/kubernetes/feed/"),
    # 4. Middleware
    ("Middleware", "NGINX", "NGINX Blog", "Vendor", "https://www.f5.com/company/blog/nginx/feed"),
    ("Middleware", "Messaging / API", "The New Stack", "Independent", "https://thenewstack.io/feed/"),
    # 5. OS
    ("OS", "Linux / Virtualization", "ServeTheHome", "Independent", "https://www.servethehome.com/feed/"),
    ("OS", "Enterprise OS", "The Register", "Independent", "https://www.theregister.com/software/headlines.atom"),
    # 6. Security
    ("Security", "Security Advisories", "BleepingComputer", "Independent", "https://www.bleepingcomputer.com/feed/"),
    ("Security", "Threat Intel", "The Hacker News", "Independent", "https://feeds.feedburner.com/TheHackersNews"),
    # 7. Hardware
    ("Hardware", "NVIDIA GPU", "NVIDIA Technical Blog", "Vendor", "https://developer.nvidia.com/blog/feed"),
    ("Hardware", "Silicon & Infra", "Ars Technica", "Independent", "https://feeds.arstechnica.com/arstechnica/technology-lab"),
    # 8. AI
    ("AI", "AI Infrastructure", "The New Stack AI", "Independent", "https://thenewstack.io/category/ai/feed/"),
    # 9. Datacenter
    ("Datacenter", "DC Facilities", "Data Center Dynamics", "Independent", "https://www.datacenterdynamics.com/en/rss/"),
    ("Datacenter", "Power & Cooling", "Data Center Frontier", "Independent", "https://www.datacenterfrontier.com/feed/"),
    # 10. Storage
    ("Storage", "Storage & SAN", "Blocks & Files", "Independent", "https://blocksandfiles.com/feed/"),
    # 11. Networking
    ("Networking", "NetOps & BGP", "Packet Pushers", "Independent", "https://packetpushers.net/feed/"),
    # 12. Observability
    ("Observability", "OpenTelemetry", "OpenTelemetry Blog", "Vendor", "https://opentelemetry.io/blog/index.xml"),
    ("Observability", "Prometheus", "Prometheus Blog", "Vendor", "https://prometheus.io/blog/feed.xml"),
    # 13. Backup/DR
    ("Backup/DR", "Cyber Resilience", "StorageNewsletter", "Independent", "https://www.storagenewsletter.com/feed/"),
    # 14. Automation/IaC
    ("Automation/IaC", "OpenTofu", "OpenTofu Blog", "Vendor", "https://opentofu.org/blog/feed.xml"),
    ("Automation/IaC", "Platform Eng", "The New Stack DevOps", "Independent", "https://thenewstack.io/category/devops/feed/"),
]

# Per-source results of the current run: name -> {"ok": bool, "items": int, "error": str | None}
RUN_STATS = {}


def make_id(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def clean_html(raw: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw or "")).strip()


def record_stat(name: str, ok: bool, items: int = 0, error: str = None) -> None:
    RUN_STATS[name] = {"ok": ok, "items": items, "error": error}


def fetch_url(url: str, timeout: int = 20, headers: dict = None, retries: int = 3) -> str:
    """GET with retries and exponential backoff on transient errors."""
    request_headers = {
        "User-Agent": "InfraPulse-Ops-Bot/1.0 (+https://github.com/yavuzuf/infrapulse-feed)",
        "Accept": "application/json, application/xml, text/xml, */*",
    }
    if headers:
        request_headers.update(headers)

    last_exc = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=request_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in (403, 429, 500, 502, 503, 504):
                break  # 404 and friends will not get better by retrying
        except Exception as exc:  # timeouts, DNS, connection resets
            last_exc = exc
        if attempt < retries - 1:
            time.sleep(3 * (2 ** attempt))
    raise last_exc


def nvd_get(params: dict) -> dict:
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else None
    raw = fetch_url(f"{NVD_API_URL}?{urllib.parse.urlencode(params)}", timeout=40, headers=headers)
    time.sleep(NVD_DELAY_SECONDS)
    return json.loads(raw)


def fetch_cisa_kev_map() -> dict:
    """Returns a dict mapping CVE ID -> KEV entry metadata."""
    kev_map = {}
    try:
        raw = fetch_url(CISA_KEV_JSON_URL, timeout=25)
        data = json.loads(raw)
        for entry in data.get("vulnerabilities", []):
            cve_id = (entry.get("cveID") or "").strip().upper()
            if cve_id:
                kev_map[cve_id] = entry
        print(f"[INFO] Loaded {len(kev_map)} CISA KEV entries.")
        record_stat("CISA KEV", True, len(kev_map))
    except Exception as exc:
        print(f"[WARN] CISA KEV fetch failed: {exc}")
        record_stat("CISA KEV", False, error=str(exc)[:200])
    return kev_map


def extract_highest_cvss(metrics: dict):
    """Extracts highest baseScore strictly > 8.0 and its CVSS version."""
    best_score = None
    best_ver = None
    for key, ver in (("cvssMetricV40", "v4.0"), ("cvssMetricV31", "v3.1"), ("cvssMetricV30", "v3.0")):
        for metric in metrics.get(key, []):
            score = metric.get("cvssData", {}).get("baseScore")
            if score is not None:
                val = float(score)
                if val > 8.0 and (best_score is None or val > best_score):
                    best_score = val
                    best_ver = ver
    return best_score, best_ver


def cpe_text(cve: dict) -> str:
    """Vendor/product words from the CPE matches of a CVE, e.g. 'cpe:2.3:a:redhat:openshift' -> 'redhat openshift'."""
    words = []
    for config in cve.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                parts = (match.get("criteria") or "").split(":")
                if len(parts) > 4:
                    words.append(f"{parts[3]} {parts[4]}".replace("_", " "))
    return " ".join(words[:40])


def build_cve_item(cve: dict, kev_map: dict):
    """Builds a feed item from an NVD CVE record, or None if it does not satisfy CVSS > 8.0."""
    cve_id = (cve.get("id") or "").strip().upper()
    if not cve_id:
        return None
    score, version = extract_highest_cvss(cve.get("metrics", {}))
    if score is None or score <= 8.0:
        return None

    is_kev = cve_id in kev_map
    kev_entry = kev_map.get(cve_id, {})
    descs = cve.get("descriptions", [])
    en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    summary = clean_html(en_desc)[:340] or f"High-severity vulnerability {cve_id} (CVSS {score:.1f})."
    pub_date = (cve.get("published") or datetime.date.today().isoformat())[:10]
    category, sub_tag = map_domain(f"{en_desc} {cpe_text(cve)} {kev_entry.get('vendorProject', '')} {kev_entry.get('product', '')}")

    kev_note = f" Listed in CISA KEV (due {kev_entry.get('dueDate', 'ASAP')})." if is_kev else ""
    return {
        "id": make_id(f"nvd-{cve_id}"),
        "headline": f"{cve_id} (CVSS {score:.1f}): {summary[:90].rstrip()}...",
        "category": category,
        "subTag": f"{sub_tag} · CVSS {score:.1f}",
        "cveId": cve_id,
        "cvssScore": score,
        "cvssVersion": version or "v3.1",
        "isKev": is_kev,
        "sourceName": "NIST NVD + CISA KEV" if is_kev else "NIST NVD",
        "sourceType": "Vendor",
        "sourceUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "severity": "Critical Patch",
        "date": pub_date,
        "summary": f"{summary}{kev_note}",
        "takeaway": f"Verify exposure for {cve_id} (CVSS {score:.1f}) and apply vendor patches immediately.",
    }


def fetch_high_cvss_nvd(kev_map: dict, days_back: int = 7, limit: int = 60, max_pages: int = 3) -> list:
    """Pages through recent HIGH/CRITICAL CVEs (CVSS v3 and v4) and keeps only those with a score > 8.0."""
    found = {}
    failures = []
    now = datetime.datetime.now(datetime.timezone.utc)
    start_str = (now - datetime.timedelta(days=days_back)).strftime("%Y-%m-%dT00:00:00.000")
    end_str = now.strftime("%Y-%m-%dT23:59:59.000")

    for param in ("cvssV3Severity", "cvssV4Severity"):
        for severity in ("CRITICAL", "HIGH"):
            start_index = 0
            try:
                for _ in range(max_pages):
                    payload = nvd_get({
                        "pubStartDate": start_str,
                        "pubEndDate": end_str,
                        param: severity,
                        "resultsPerPage": 200,
                        "startIndex": start_index,
                    })
                    vulns = payload.get("vulnerabilities", [])
                    for vuln in vulns:
                        item = build_cve_item(vuln.get("cve", {}), kev_map)
                        if item and item["cveId"] not in found:
                            found[item["cveId"]] = item
                    start_index += len(vulns)
                    if not vulns or start_index >= int(payload.get("totalResults", 0)):
                        break
            except Exception as exc:
                failures.append(f"{param}={severity}: {exc}")
                print(f"[WARN] NVD query {param}={severity} failed: {exc}")

    items = sorted(found.values(), key=lambda i: (i["isKev"], i["cvssScore"]), reverse=True)[:limit]
    print(f"[INFO] Collected {len(items)} NVD CVEs with CVSS > 8.0.")
    record_stat("NIST NVD", not failures, len(items), "; ".join(failures)[:200] or None)
    return items


def build_kev_advisories(kev_map: dict, known_cves: set, days: int = 30, limit: int = 25) -> list:
    """Recent CISA KEV additions that NVD paging did not already return.

    The real CVSS score is looked up in NVD; entries without a score > 8.0 are skipped, never invented.
    """
    items = []
    cutoff = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    recent = sorted(
        (e for e in kev_map.values() if (e.get("dateAdded") or "") >= cutoff),
        key=lambda e: e.get("dateAdded", ""),
        reverse=True,
    )
    lookups = 0
    for entry in recent:
        cve_id = (entry.get("cveID") or "").strip().upper()
        if not cve_id or cve_id in known_cves:
            continue
        if lookups >= limit:
            break
        lookups += 1
        try:
            payload = nvd_get({"cveId": cve_id})
            vulns = payload.get("vulnerabilities", [])
            if not vulns:
                continue
            item = build_cve_item(vulns[0].get("cve", {}), kev_map)
            if item:
                item["date"] = (entry.get("dateAdded") or item["date"])[:10]
                items.append(item)
        except Exception as exc:
            print(f"[WARN] NVD lookup for KEV {cve_id} failed: {exc}")
    print(f"[INFO] Added {len(items)} KEV advisories after NVD score lookup ({lookups} lookups).")
    return items


_RELEASE_VERB = re.compile(
    r"\b(releas\w*|generally available|general availability|\bGA\b|launch\w*|ships?|shipped|"
    r"now available|announc\w*|introduc\w*|unveil\w*)\b", re.I)
_VERSION = re.compile(r"\b(v|version\s+)?\d+\.\d+(\.\d+)?\b|\b(v|version\s+)\d+\b", re.I)
_MAJOR_PHRASE = re.compile(r"\b(major release|general availability|generally available|\bGA\b)\b", re.I)
_FEATURE_HINT = re.compile(
    r"\b(support for|adds?|new feature|update[sd]?|improv\w*|enhanc\w*|preview|beta|patch)\b", re.I)


def classify_impact(headline: str, summary: str, source_type: str) -> str:
    """Impact level for non-CVE items: Major Release, Feature Update or Industry Trend."""
    title = headline or ""
    text = f"{title} {summary or ''}"
    # Major Release: a release/launch verb plus a version number in the headline, or an explicit GA/major phrase.
    if (_RELEASE_VERB.search(title) and _VERSION.search(title)) or _MAJOR_PHRASE.search(title):
        return "Major Release"
    # Vendor engineering posts are product updates by default.
    if source_type == "Vendor":
        return "Feature Update"
    # Independent coverage: product news stays Feature Update, everything else is an industry trend.
    if _RELEASE_VERB.search(title) and _FEATURE_HINT.search(text):
        return "Feature Update"
    return "Industry Trend"


def rss_takeaway(severity: str, source_name: str) -> str:
    """Only releases get an action item; for other news it would be a meaningless template sentence."""
    if severity == "Major Release":
        return (f"Read the {source_name} release notes, check version compatibility and "
                f"plan a staged upgrade for the affected environments.")
    return ""


ATOM_NS = "{http://www.w3.org/2005/Atom}"


def parse_entry_date(entry) -> str:
    """Real publication date (YYYY-MM-DD, UTC) of an RSS/Atom entry, or today's date if none can be parsed."""
    today = datetime.date.today()
    for tag in ("pubDate", "published", "updated", "{http://purl.org/dc/elements/1.1/}date",
                f"{ATOM_NS}published", f"{ATOM_NS}updated"):
        el = entry.find(tag)
        raw = (el.text or "").strip() if el is not None else ""
        if not raw:
            continue
        parsed = None
        try:
            parsed = parsedate_to_datetime(raw)  # RFC 822 (RSS)
        except (TypeError, ValueError, IndexError):
            try:
                parsed = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))  # ISO 8601 (Atom)
            except ValueError:
                continue
        if parsed is None:
            continue
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(datetime.timezone.utc)
        # Never trust dates in the future (broken feeds)
        return min(parsed.date(), today).isoformat()
    return today.isoformat()


def canonical_url(url: str) -> str:
    """Normalises a URL so the same story from different feeds compares equal."""
    try:
        parts = urllib.parse.urlsplit((url or "").strip())
    except ValueError:
        return (url or "").strip()
    query = [
        (k, v) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if not k.lower().startswith("utm_") and k.lower() not in ("fbclid", "gclid", "ref")
    ]
    path = parts.path.rstrip("/") or "/"
    return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, urllib.parse.urlencode(query), ""))


def parse_rss_items(category: str, sub_tag: str, source_name: str, source_type: str, url: str) -> list:
    items = []
    stat_name = f"{source_name} / {category}"
    try:
        xml_text = fetch_url(url, timeout=20)
        root = ET.fromstring(xml_text)
        entries = root.findall(".//item") or root.findall(f".//{ATOM_NS}entry")

        for entry in entries[:PER_FEED_LIMIT]:
            title_el = entry.find("title")
            if title_el is None:
                title_el = entry.find(f"{ATOM_NS}title")
            title = clean_html(title_el.text if title_el is not None else "")

            link = ""
            link_el = entry.find("link")
            if link_el is not None:
                link = (link_el.text or link_el.attrib.get("href") or "").strip()
            if not link:
                atom_link = entry.find(f"{ATOM_NS}link")
                if atom_link is not None:
                    link = (atom_link.attrib.get("href") or "").strip()

            desc_el = entry.find("description")
            if desc_el is None:
                desc_el = entry.find("summary")
            if desc_el is None:
                desc_el = entry.find(f"{ATOM_NS}summary")
            summary = clean_html(desc_el.text if desc_el is not None else "")[:320]

            if title and link.startswith("http"):
                severity = classify_impact(title, summary, source_type)
                items.append({
                    "id": make_id(f"{category}-{title}-{link}"),
                    "headline": title,
                    "category": category,
                    "subTag": sub_tag,
                    "cveId": None,
                    "cvssScore": None,
                    "cvssVersion": None,
                    "isKev": False,
                    "sourceName": source_name,
                    "sourceType": source_type,
                    "sourceUrl": link,
                    "severity": severity,
                    "impactAuto": True,
                    "date": parse_entry_date(entry),
                    "summary": summary or f"Recent engineering update from {source_name} in {category}.",
                    "takeaway": rss_takeaway(severity, source_name),
                })
        record_stat(stat_name, True, len(items))
    except Exception as exc:
        print(f"[WARN] RSS failed for {source_name} ({category}): {exc}")
        record_stat(stat_name, False, error=str(exc)[:200])
    return items


def load_json(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"[WARN] Could not read {path}: {exc}")
        return default


def load_existing_archive(path: str = DATA_PATH) -> list:
    data = load_json(path, [])
    return data if isinstance(data, list) else []


def merge_duplicate(keep: dict, dup: dict) -> None:
    """Records the categories of a duplicate story on the item that is kept."""
    extra = set(keep.get("alsoIn", []))
    for cat in [dup.get("category")] + list(dup.get("alsoIn", [])):
        if cat and cat != keep.get("category"):
            extra.add(cat)
    if extra:
        keep["alsoIn"] = sorted(extra)


def apply_overrides(items: list, overrides: dict) -> list:
    """Manual corrections from data/overrides.json, keyed by item id or canonical source URL.

    Supported fields: "severity", "category", "hidden" (true drops the item).
    """
    if not isinstance(overrides, dict) or not overrides:
        return items
    result = []
    for item in items:
        ov = overrides.get(item.get("id")) or overrides.get(canonical_url(item.get("sourceUrl", "")))
        if isinstance(ov, dict):
            if ov.get("hidden"):
                continue
            if ov.get("severity") in SEVERITIES and not item.get("cveId"):
                item["severity"] = ov["severity"]
                item["impactAuto"] = False
                item["takeaway"] = rss_takeaway(item["severity"], item.get("sourceName", "the vendor"))
            if ov.get("category") in CATEGORIES:
                item["category"] = ov["category"]
        result.append(item)
    return result


def merge_and_prune(combined: list, today: datetime.date = None) -> list:
    """Applies the rolling window, the CVSS > 8.0 rule and de-duplication (by CVE id or canonical URL)."""
    today = today or datetime.date.today()
    cutoff_date = (today - datetime.timedelta(days=WINDOW_DAYS)).isoformat()
    by_key = {}
    final_items = []

    for item in combined:
        item_date = (item.get("date") or today.isoformat())[:10]
        if item_date < cutoff_date:
            continue

        # Enforce strict CVSS > 8.0 rule for any CVE item
        cve_id = item.get("cveId")
        cvss_score = item.get("cvssScore")
        if cve_id and not (isinstance(cvss_score, (int, float)) and float(cvss_score) > 8.0):
            continue

        if not cve_id:
            # Re-tag archived news so older entries pick up the current impact rules (unless set manually)
            if item.get("impactAuto", True):
                item["severity"] = classify_impact(item.get("headline", ""), item.get("summary", ""), item.get("sourceType", ""))
                item["impactAuto"] = True
            item["takeaway"] = rss_takeaway(item.get("severity", "Feature Update"), item.get("sourceName", "the vendor"))

        item_id = item.get("id") or make_id(f"{item.get('headline', '')}-{item.get('sourceUrl', '')}")
        item["id"] = item_id
        item["date"] = item_date

        key = f"cve:{cve_id.upper()}" if cve_id else f"url:{canonical_url(item.get('sourceUrl', ''))}"
        if key in by_key:
            merge_duplicate(by_key[key], item)
            continue
        by_key[key] = item
        final_items.append(item)

    final_items.sort(key=lambda x: (x.get("date", ""), 1 if x.get("cvssScore") else 0), reverse=True)
    return final_items


def build_health(previous: dict, run_stats: dict, now: datetime.datetime) -> dict:
    """Per-source health, including consecutive failures so permanently broken feeds become visible."""
    prev_sources = (previous or {}).get("sources", {}) if isinstance(previous, dict) else {}
    sources = {}
    for name, stat in sorted(run_stats.items()):
        prev = prev_sources.get(name, {})
        failures = 0 if stat["ok"] else int(prev.get("consecutiveFailures", 0)) + 1
        sources[name] = {
            "ok": stat["ok"],
            "items": stat["items"],
            "error": stat["error"],
            "consecutiveFailures": failures,
            "lastSuccess": now.isoformat(timespec="seconds") if stat["ok"] else prev.get("lastSuccess"),
        }
    return {"generatedAt": now.isoformat(timespec="seconds"), "sources": sources}


def main():
    RUN_STATS.clear()
    kev_map = fetch_cisa_kev_map()
    nvd_items = fetch_high_cvss_nvd(kev_map=kev_map, days_back=7)
    kev_items = build_kev_advisories(kev_map=kev_map, known_cves={i["cveId"] for i in nvd_items})

    rss_items = []
    for src in RSS_SOURCES:
        rss_items.extend(parse_rss_items(*src))

    # Older versions of the collector invented a CVSS 9.0 score for KEV entries; drop those archived copies.
    existing_items = [i for i in load_existing_archive(DATA_PATH) if i.get("sourceName") != "CISA KEV Catalog"]

    final_items = merge_and_prune(nvd_items + kev_items + rss_items + existing_items)
    final_items = apply_overrides(final_items, load_json(OVERRIDES_PATH, {}))

    os.makedirs("data", exist_ok=True)
    with open(DATA_PATH, "w", encoding="utf-8") as f:
        json.dump(final_items, f, ensure_ascii=False, indent=2)

    now = datetime.datetime.now(datetime.timezone.utc)
    health = build_health(load_json(HEALTH_PATH, {}), RUN_STATS, now)
    with open(HEALTH_PATH, "w", encoding="utf-8") as f:
        json.dump(health, f, ensure_ascii=False, indent=2)

    failed = [n for n, s in health["sources"].items() if not s["ok"]]
    stale = [n for n, s in health["sources"].items() if s["consecutiveFailures"] >= STALE_AFTER_FAILURES]
    print(f"[SUCCESS] Wrote {len(final_items)} advisories (rolling {WINDOW_DAYS}-day window, CVSS > 8.0) to {DATA_PATH}")
    print(f"[HEALTH] {len(health['sources']) - len(failed)}/{len(health['sources'])} sources ok this run.")
    if failed:
        print(f"[HEALTH] Failed this run: {', '.join(failed)}")
    if stale:
        print(f"[HEALTH] STALE (>= {STALE_AFTER_FAILURES} consecutive failures): {', '.join(stale)}")


if __name__ == "__main__":
    main()
