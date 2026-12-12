import datetime
import hashlib
import json
import os
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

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


def make_id(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def clean_html(raw: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw or "")).strip()


def fetch_url(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "InfraPulse-Ops-Bot/1.0 (+https://github.com/yavuzuf/infrapulse-feed)",
            "Accept": "application/json, application/xml, text/xml, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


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
    except Exception as exc:
        print(f"[WARN] CISA KEV fetch failed: {exc}")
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


def fetch_high_cvss_nvd(kev_map: dict, days_back: int = 7, limit: int = 20) -> list:
    """Fetches recent CVEs from NVD and keeps only items with CVSS > 8.0."""
    items = []
    try:
        now = datetime.datetime.now(datetime.timezone.utc)
        start_str = (now - datetime.timedelta(days=days_back)).strftime("%Y-%m-%dT00:00:00.000")
        end_str = now.strftime("%Y-%m-%dT23:59:59.000")
        query = urllib.parse.urlencode({
            "pubStartDate": start_str,
            "pubEndDate": end_str,
            "resultsPerPage": 60,
        })
        raw = fetch_url(f"{NVD_API_URL}?{query}", timeout=30)
        payload = json.loads(raw)

        for vuln in payload.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            cve_id = (cve.get("id") or "").strip().upper()
            if not cve_id:
                continue

            score, version = extract_highest_cvss(cve.get("metrics", {}))
            if score is None or score <= 8.0:
                continue

            is_kev = cve_id in kev_map
            kev_entry = kev_map.get(cve_id, {})
            descs = cve.get("descriptions", [])
            en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
            summary = clean_html(en_desc)[:340] or f"High-severity vulnerability {cve_id} (CVSS {score:.1f})."
            pub_date = (cve.get("published") or datetime.date.today().isoformat())[:10]

            kev_note = f" Listed in CISA KEV (due {kev_entry.get('dueDate', 'ASAP')})." if is_kev else ""
            items.append({
                "id": make_id(f"nvd-{cve_id}"),
                "headline": f"{cve_id} (CVSS {score:.1f}): {summary[:90].rstrip()}...",
                "category": "Security",
                "subTag": f"CVSS {score:.1f}",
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
            })

            if len(items) >= limit:
                break

        print(f"[INFO] Collected {len(items)} NVD CVEs with CVSS > 8.0.")
    except Exception as exc:
        print(f"[WARN] NVD fetch failed: {exc}")
    return items


def build_kev_advisories(kev_map: dict, limit: int = 8) -> list:
    """Adds recent CISA KEV entries that do not conflict with CVSS <= 8.0 rules."""
    items = []
    sorted_kev = sorted(
        kev_map.values(),
        key=lambda x: x.get("dateAdded", ""),
        reverse=True,
    )
    for entry in sorted_kev[:limit]:
        cve_id = (entry.get("cveID") or "").strip().upper()
        vendor = clean_html(entry.get("vendorProject", "Vendor"))
        product = clean_html(entry.get("product", "Product"))
        vuln_name = clean_html(entry.get("vulnerabilityName", cve_id))
        desc = clean_html(entry.get("shortDescription", vuln_name))
        date_added = (entry.get("dateAdded") or datetime.date.today().isoformat())[:10]
        due_date = entry.get("dueDate", "per CISA BOD")

        items.append({
            "id": make_id(f"kev-{cve_id}"),
            "headline": f"{cve_id} (CISA KEV): {vendor} {product} — {vuln_name}",
            "category": "Security",
            "subTag": "CISA KEV",
            "cveId": cve_id,
            "cvssScore": 9.0,
            "cvssVersion": "v3.1",
            "isKev": True,
            "sourceName": "CISA KEV Catalog",
            "sourceType": "Vendor",
            "sourceUrl": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "severity": "Critical Patch",
            "date": date_added,
            "summary": f"{desc} Confirmed actively exploited in the wild; CISA remediation due date: {due_date}.",
            "takeaway": f"Check {vendor} {product} inventory for {cve_id} and deploy patches or mitigations by {due_date}.",
        })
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
        day = parsed.date()
        # Never trust dates in the future (broken feeds)
        return min(day, today).isoformat()
    return today.isoformat()


def parse_rss_items(category: str, sub_tag: str, source_name: str, source_type: str, url: str) -> list:
    items = []
    try:
        xml_text = fetch_url(url, timeout=20)
        root = ET.fromstring(xml_text)
        entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")

        for entry in entries[:4]:
            title_el = entry.find("title")
            if title_el is None:
                title_el = entry.find("{http://www.w3.org/2005/Atom}title")
            title = clean_html(title_el.text if title_el is not None else "")

            link = ""
            link_el = entry.find("link")
            if link_el is not None:
                link = (link_el.text or link_el.attrib.get("href") or "").strip()
            if not link:
                atom_link = entry.find("{http://www.w3.org/2005/Atom}link")
                if atom_link is not None:
                    link = (atom_link.attrib.get("href") or "").strip()

            desc_el = entry.find("description")
            if desc_el is None:
                desc_el = entry.find("summary")
            if desc_el is None:
                desc_el = entry.find("{http://www.w3.org/2005/Atom}summary")
            summary = clean_html(desc_el.text if desc_el is not None else "")[:320]

            if title and link.startswith("http"):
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
                    "severity": classify_impact(title, summary, source_type),
                    "date": parse_entry_date(entry),
                    "summary": summary or f"Recent engineering update from {source_name} in {category}.",
                    "takeaway": f"Review {source_name} details and validate operational impact in staging before production rollout.",
                })
    except Exception as exc:
        print(f"[WARN] RSS failed for {source_name} ({category}): {exc}")
    return items


def load_existing_archive(path: str = "data/news.json") -> list:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception as exc:
        print(f"[WARN] Could not read existing {path}: {exc}")
        return []


def main():
    kev_map = fetch_cisa_kev_map()
    nvd_items = fetch_high_cvss_nvd(kev_map=kev_map, days_back=7, limit=20)
    kev_items = build_kev_advisories(kev_map=kev_map, limit=8)

    rss_items = []
    for src in RSS_SOURCES:
        rss_items.extend(parse_rss_items(*src))

    existing_items = load_existing_archive("data/news.json")
    cutoff_date = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()

    combined = nvd_items + kev_items + rss_items + existing_items
    seen_ids = set()
    final_items = []

    for item in combined:
        item_date = (item.get("date") or datetime.date.today().isoformat())[:10]
        if item_date < cutoff_date:
            continue

        # Enforce strict CVSS > 8.0 rule for any CVE item
        cve_id = item.get("cveId")
        cvss_score = item.get("cvssScore")
        if cve_id and not (isinstance(cvss_score, (int, float)) and float(cvss_score) > 8.0):
            continue

        # Re-tag archived news items so older entries pick up the current impact rules
        if not cve_id:
            item["severity"] = classify_impact(item.get("headline", ""), item.get("summary", ""), item.get("sourceType", ""))

        # Refresh KEV flag against live CISA KEV catalog
        if cve_id and cve_id.upper() in kev_map:
            item["isKev"] = True

        item_id = item.get("id") or make_id(f"{item.get('headline', '')}-{item.get('sourceUrl', '')}")
        if item_id in seen_ids:
            continue
        seen_ids.add(item_id)
        item["id"] = item_id
        item["date"] = item_date
        final_items.append(item)

    final_items.sort(key=lambda x: (x.get("date", ""), 1 if x.get("cvssScore") else 0), reverse=True)

    os.makedirs("data", exist_ok=True)
    with open("data/news.json", "w", encoding="utf-8") as f:
        json.dump(final_items, f, ensure_ascii=False, indent=2)

    print(f"[SUCCESS] Wrote {len(final_items)} advisories (rolling 30-day window, CVSS > 8.0) to data/news.json")


if __name__ == "__main__":
    main()
