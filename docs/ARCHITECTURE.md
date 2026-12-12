InfraPulse Ops Intelligence (yavuzuf/infrapulse-feed) is a lightweight, zero-backend operational intelligence dashboard designed for infrastructure and SRE teams to track releases, architecture updates, and high-severity vulnerabilities (CVSS > 8.0) across 14 InfraOps domains from a single view, while keeping feed collection automated and decoupled from the front end.

1. Website Purpose
Unified InfraOps & CVE Triage: Aggregates advisories and engineering updates across 14 domains (Databases, Cloud, Containers, Middleware, OS, Security, Hardware, AI, Datacenter, Storage, Networking, Observability, Backup/DR, and Automation/IaC) with a strict CVSS > 8.0 filter for CVE items and CISA KEV active-exploitation badges.

Fast Filtering & Ops Actionability: Lets engineers filter by domain tab, keyword search, impact level, source type (Vendor vs. Independent), stack tag, saved Ops Watchlist (localStorage), and Last 1 Day / Last 7 Days / Last 30 Days windows, then export a Markdown (.md) briefing.

Embed-Ready UI: Built as a self-contained index.html page (Tailwind CSS via CDN) with top safe-area padding and sandbox-safe external link handling so it embeds cleanly inside Google Sites or other web hosts.

2. Architecture & Working Principle
The system separates data collection and persistence (GitHub) from presentation and filtering (browser):

Scheduled or Manual Collection (.github/workflows/update-feed.yml): Runs every 6 hours (17 */6 * * * UTC, i.e. :17 past 00:00, 06:00, 12:00, 18:00) or on-demand via workflow_dispatch, checking out main and running Python 3.12.

Ingestion, Filtering & Rolling Archive (scripts/fetch_infra_news.py):

Pulls CISA KEV JSON and NVD API 2.0 CVEs, retaining only vulnerabilities with cvssScore > 8.0 and marking KEV matches (isKev).

Parses RSS/Atom feeds across all 14 domains, normalizes entries with deterministic SHA-1 IDs, merges with existing data/news.json entries, deduplicates by id, and prunes items older than 30 days.

Validation & Git Commit (update-feed.yml + scripts/validate_feed.py): Validates that data/news.json is a non-empty list with required fields and no CVEs with cvssScore less than or equal to 8.0, then commits and pushes data/news.json to main only when changes exist.

Dynamic Browser Rendering (index.html): Contains no hardcoded advisory items; on load or when Sync Feed is clicked, it fetches data/news.json (cache-busted with ?t=...) from raw.githubusercontent.com and queries the latest commit timestamp for data/news.json from the GitHub Commits API, displaying it in Europe/Istanbul (TRT) on the header badge.

3. GitHub Integration & Key Trade-Offs
Layer	GitHub Component / Endpoint	Role & Operational Behavior
Automation	.github/workflows/update-feed.yml	Triggers scripts/fetch_infra_news.py on schedule or manually; requires repo contents: write permission.
Storage	data/news.json on main	Acts as a static JSON feed and rolling 30-day archive; Git history preserves older snapshots indefinitely.
Feed Delivery	[raw.githubusercontent.com/.../data/news.json](https://raw.githubusercontent.com/.../data/news.json)	Served directly to the browser without a custom backend; requires the repository to be Public for unauthenticated fetch().
Commit Stamp	[api.github.com/repos/.../commits?path=data/news.json](https://api.github.com/repos/.../commits?path=data/news.json)	Supplies the real commit time in TRT, gracefully falling back to item date/sync time if rate-limited.
Key operational trade-offs: Because index.html is static and unauthenticated on the client, browser Sync Feed pulls the latest committed data/news.json rather than triggering GitHub Actions directly (which would require a server-side token proxy), and NVD/RSS rate limits or timeouts can occasionally skip a source on a given run while the rolling 30-day archive retains prior items.