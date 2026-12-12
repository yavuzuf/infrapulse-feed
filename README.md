# InfraPulse Feed (`yavuzuf/infrapulse-feed`)

- **Dashboard (`index.html`):** Dynamically fetches `data/news.json` from `main`, displays the latest GitHub commit time for `data/news.json` in `Europe/Istanbul` (`TRT`), filters across 14 InfraOps domains and `Last 1 Day / Last 7 Days / Last 30 Days`, enforces `CVSS > 8.0`, and exports Markdown briefings.
- **Collector (`scripts/fetch_infra_news.py`):** Pulls CISA KEV, NVD (`CVSS > 8.0`), and vendor/independent RSS feeds into a rolling 30-day `data/news.json`.
- **Automation (`.github/workflows/update-feed.yml`):** Runs every 6 hours (`0 */6 * * *` UTC) and via `workflow_dispatch`, validating `data/news.json` with `scripts/validate_feed.py` before committing.

Prompted by Ufuk Yavuz

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full architecture and trade-offs.
