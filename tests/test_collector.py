import datetime
import os
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import fetch_infra_news as fin  # noqa: E402
from domain_map import map_domain  # noqa: E402


def entry(xml: str):
    return ET.fromstring(xml)


class ClassifyImpactTests(unittest.TestCase):
    def test_vendor_release_with_version_is_major(self):
        self.assertEqual(fin.classify_impact("pgAdmin 4 v9.20 Released", "", "Vendor"), "Major Release")

    def test_ga_phrase_is_major(self):
        self.assertEqual(fin.classify_impact("Feature X is now generally available", "", "Independent"), "Major Release")

    def test_plain_vendor_post_is_feature_update(self):
        self.assertEqual(fin.classify_impact("PGConf.de 2027 CFP is open", "", "Vendor"), "Feature Update")

    def test_independent_opinion_is_industry_trend(self):
        self.assertEqual(fin.classify_impact("What keeps CTOs up at night?", "", "Independent"), "Industry Trend")


class ParseEntryDateTests(unittest.TestCase):
    def test_rss_pubdate(self):
        e = entry("<item><pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate></item>")
        self.assertEqual(fin.parse_entry_date(e), "2026-12-01")

    def test_atom_published(self):
        e = entry('<entry xmlns="http://www.w3.org/2005/Atom"><published>2026-11-20T08:30:00Z</published></entry>')
        self.assertEqual(fin.parse_entry_date(e), "2026-11-20")

    def test_future_date_is_capped_at_today(self):
        e = entry("<item><pubDate>Mon, 01 Jan 2035 00:00:00 +0000</pubDate></item>")
        self.assertEqual(fin.parse_entry_date(e), datetime.date.today().isoformat())

    def test_missing_date_falls_back_to_today(self):
        self.assertEqual(fin.parse_entry_date(entry("<item></item>")), datetime.date.today().isoformat())


class CanonicalUrlTests(unittest.TestCase):
    def test_strips_tracking_fragment_and_trailing_slash(self):
        self.assertEqual(
            fin.canonical_url("HTTPS://Example.com/post/?utm_source=x&id=7#top"),
            "https://example.com/post?id=7",
        )


@unittest.skipUnless(fin.CVE_ENABLED and fin.CONFIG["slug"] == "infrapulse", "InfraPulse-specific CVE domain rules")
class DomainMapTests(unittest.TestCase):
    def test_kubernetes(self):
        self.assertEqual(map_domain("A flaw in the kubelet allows privilege escalation")[0], "Containers")

    def test_default_is_security(self):
        self.assertEqual(map_domain("An unspecified issue in a desktop app")[0], "Security")

    def test_word_boundaries(self):
        # "ilo" must not match inside "pilot"
        self.assertEqual(map_domain("The pilot program")[0], "Security")


class MergeAndPruneTests(unittest.TestCase):
    TODAY = datetime.date(2026, 12, 12)

    def item(self, **kw):
        base = {
            "id": "a", "headline": "H", "category": "Cloud", "sourceName": "S", "sourceType": "Vendor",
            "sourceUrl": "https://example.com/p", "date": "2026-12-10", "summary": "s", "takeaway": "",
            "cveId": None, "cvssScore": None, "severity": "Feature Update",
        }
        base.update(kw)
        return base

    def test_old_items_are_pruned(self):
        out = fin.merge_and_prune([self.item(date="2026-10-01")], self.TODAY)
        self.assertEqual(out, [])

    def test_low_cvss_cve_is_dropped(self):
        out = fin.merge_and_prune([self.item(cveId="CVE-1", cvssScore=7.5, severity="Critical Patch")], self.TODAY)
        self.assertEqual(out, [])

    def test_same_url_in_two_categories_is_merged(self):
        a = self.item(id="a", category="Containers")
        b = self.item(id="b", category="Middleware", sourceUrl="https://example.com/p/?utm_medium=rss")
        out = fin.merge_and_prune([a, b], self.TODAY)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["category"], "Containers")
        self.assertEqual(out[0]["alsoIn"], ["Middleware"])

    def test_same_cve_is_merged(self):
        a = self.item(id="a", cveId="CVE-2026-1", cvssScore=9.1, severity="Critical Patch", sourceUrl="https://n/1")
        b = self.item(id="b", cveId="CVE-2026-1", cvssScore=9.0, severity="Critical Patch", sourceUrl="https://k/1")
        self.assertEqual(len(fin.merge_and_prune([a, b], self.TODAY)), 1)

    def test_only_major_release_gets_takeaway(self):
        feature = fin.merge_and_prune([self.item(headline="Blog post")], self.TODAY)[0]
        major = fin.merge_and_prune([self.item(id="m", sourceUrl="https://e/m", headline="Tool 2.0 released")], self.TODAY)[0]
        self.assertEqual(feature["takeaway"], "")
        self.assertIn("release notes", major["takeaway"])


class OverridesTests(unittest.TestCase):
    def test_hidden_and_severity_override(self):
        items = [
            {"id": "a", "sourceUrl": "https://e/a", "severity": "Feature Update", "sourceName": "S", "cveId": None},
            {"id": "b", "sourceUrl": "https://e/b", "severity": "Feature Update", "sourceName": "S", "cveId": None},
        ]
        out = fin.apply_overrides(items, {"a": {"severity": "Major Release"}, "b": {"hidden": True}})
        self.assertEqual([i["id"] for i in out], ["a"])
        self.assertEqual(out[0]["severity"], "Major Release")
        self.assertFalse(out[0]["impactAuto"])


class HealthTests(unittest.TestCase):
    def test_consecutive_failures_accumulate_and_reset(self):
        now = datetime.datetime(2026, 12, 12, tzinfo=datetime.timezone.utc)
        first = fin.build_health({}, {"x": {"ok": False, "items": 0, "error": "boom"}}, now)
        second = fin.build_health(first, {"x": {"ok": False, "items": 0, "error": "boom"}}, now)
        self.assertEqual(second["sources"]["x"]["consecutiveFailures"], 2)
        third = fin.build_health(second, {"x": {"ok": True, "items": 3, "error": None}}, now)
        self.assertEqual(third["sources"]["x"]["consecutiveFailures"], 0)


if __name__ == "__main__":
    unittest.main()
