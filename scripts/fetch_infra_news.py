import datetime
import hashlib
import json
import os
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

RSS_SOURCES = [
    ("Databases", "PostgreSQL", "PostgreSQL News", "Vendor", "https://www.postgresql.org/news.rss"),
    ("Cloud", "AWS", "AWS News Blog", "Vendor", "https://aws.amazon.com/blogs/aws/feed/"),
    ("Cloud", "GCP", "Google Cloud Blog", "Vendor", "https://cloudblog.withgoogle.com/rss/"),
    ("Containers", "Kubernetes", "CNCF Blog", "Vendor", "https://www.cncf.io/feed/"),
    ("Middleware", "NGINX", "NGINX Blog", "Vendor", "https://blog.nginx.org/feed/"),
    ("Security", "CISA KEV", "CISA KEV", "Vendor", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("Observability", "OpenTelemetry", "OpenTelemetry Blog", "Vendor", "https://opentelemetry.io/blog/index.xml"),
    ("Observability", "Prometheus", "Prometheus Blog", "Vendor", "https://prometheus.io/blog/feed.xml"),
    ("Automation/IaC", "OpenTofu", "OpenTofu Blog", "Vendor", "https://opentofu.org/blog/feed.xml"),
    ("Storage", "Ceph", "Ceph Blog", "Vendor", "https://ceph.io/en/news/blog/index.xml"),
]

def make_id(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:10]

def clean_html(raw: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw or "")).strip()

def fetch_url(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "InfraPulse-Ops-Bot/1.0 (+https://github.com)"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")

def parse_rss_items(category, sub_tag, source_name, source_type, url):
    items = []
    try:
        xml_text = fetch_url(url)
        root = ET.fromstring(xml_text)
        entries = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
        for entry in entries[:6]:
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
                    "id": make_id(title + link),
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
                    "severity": "Feature Update",
                    "date": datetime.date.today().isoformat(),
                    "summary": summary or f"Latest update from {source_name} in {category}.",
                    "takeaway": f"Review {source_name} release notes and validate impact on staging before rollout."
                })
    except Exception as exc:
        print(f"[WARN] RSS failed for {source_name}: {exc}")
    return items

def fetch_high_cvss_nvd(limit: int = 12):
    items = []
    try:
        now = datetime.datetime.now(datetime.timezone.utc)
        start = (now - datetime.timedelta(days=7)).strftime("%Y-%m-%dT00:00:00.000")
        end = now.strftime("%Y-%m-%dT23:59:59.000")
        params = urllib.parse.urlencode({
            "pubStartDate": start,
            "pubEndDate": end,
            "resultsPerPage": 40
        })
        api_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"
        raw_json = fetch_url(api_url, timeout=25)
        payload = json.loads(raw_json)

        for vuln in payload.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            cve_id = cve.get("id")
            metrics = cve.get("metrics", {})

            score = None
            version = None
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                arr = metrics.get(key)
                if arr:
                    score = float(arr[0]["cvssData"]["baseScore"])
                    version = "v4.0" if "40" in key else ("v3.1" if "31" in key else "v3.0")
                    break

            # Strict CVSS > 8.0 rule
            if score is None or score <= 8.0:
                continue

            descs = cve.get("descriptions", [])
            en_desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            summary = clean_html(en_desc)[:320]

            items.append({
                "id": make_id(cve_id),
                "headline": f"{cve_id} (CVSS {score:.1f}): {summary[:95]}...",
                "category": "Security",
                "subTag": f"CVSS {score:.1f}",
                "cveId": cve_id,
                "cvssScore": score,
                "cvssVersion": version or "v3.1",
                "isKev": False,
                "sourceName": "NIST NVD",
                "sourceType": "Vendor",
                "sourceUrl": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "severity": "Critical Patch",
                "date": datetime.date.today().isoformat(),
                "summary": summary,
                "takeaway": f"Confirm whether affected packages run in your fleet and apply vendor patches for {cve_id} (CVSS > 8.0)."
            })
            if len(items) >= limit:
                break
    except Exception as exc:
        print(f"[WARN] NVD fetch skipped: {exc}")
    return items

def main():
    all_items = fetch_high_cvss_nvd(limit=12)
    for src in RSS_SOURCES:
        all_items.extend(parse_rss_items(*src))

    # Deduplicate by id
    seen = set()
    unique_items = []
    for item in all_items:
        if item["id"] not in seen:
            seen.add(item["id"])
            unique_items.append(item)

    os.makedirs("data", exist_ok=True)
    with open("data/news.json", "w", encoding="utf-8") as f:
        json.dump(unique_items, f, ensure_ascii=False, indent=2)
    print(f"Wrote {len(unique_items)} advisories to data/news.json")

if __name__ == "__main__":
    main()
