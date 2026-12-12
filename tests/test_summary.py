import datetime
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import generate_summary as gs  # noqa: E402

_patcher = None


def setUpModule():
    """These tests describe the CVE-mode summary shape regardless of the repo's topic config."""
    global _patcher
    _patcher = mock.patch.multiple(gs, CVE_MODE=True, CVE_ITEMS=1, NEWS_ITEMS=3, TOTAL_ITEMS=4)
    _patcher.start()


def tearDownModule():
    _patcher.stop()


NOW = datetime.datetime(2026, 12, 12, 10, 0, tzinfo=datetime.timezone.utc)


def item(i, date="2026-12-12", **kw):
    base = {"id": f"id{i}", "headline": f"H{i}", "category": "Security", "sourceName": "S",
            "sourceUrl": f"https://example.com/{i}", "date": date, "summary": "x", "severity": "Feature Update"}
    base.update(kw)
    return base


def model_item(i, **kw):
    d = {"id": f"id{i}", "headline": "h", "why": "w", "action": "a"}
    d.update(kw)
    return d


class SelectCandidatesTests(unittest.TestCase):
    def ids(self, news):
        return [c["id"] for c in gs.select_candidates(news, NOW.date())]

    def test_kev_and_high_cvss_rank_first_within_cves(self):
        news = [item(2, cvssScore=9.1, cveId="CVE-1"), item(3, cvssScore=8.5, cveId="CVE-2", isKev=True)]
        self.assertEqual(self.ids(news), ["id3", "id2"])

    def test_cves_cannot_crowd_out_news(self):
        news = [item(i, cvssScore=9.0, cveId=f"CVE-{i}", isKev=True) for i in range(100, 150)] + [item(1), item(2)]
        ids = self.ids(news)
        self.assertEqual(len([i for i in ids if i.startswith("id1") and len(i) == 5]), gs.CVE_CANDIDATES)
        self.assertIn("id1", ids)
        self.assertIn("id2", ids)

    def test_old_items_excluded_when_recent_exist(self):
        news = [item(1), item(2, date="2026-11-01")]
        self.assertEqual(self.ids(news), ["id1"])

    def test_falls_back_to_archive_when_nothing_recent(self):
        self.assertEqual(self.ids([item(1, date="2026-11-01")]), ["id1"])

    def test_news_capped(self):
        news = [item(i) for i in range(100)]
        self.assertEqual(len(self.ids(news)), gs.NEWS_CANDIDATES)


class BuildSummaryTests(unittest.TestCase):
    def setUp(self):
        self.cands = [item(1, cveId="CVE-1", cvssScore=9.0), item(2, cveId="CVE-2", cvssScore=9.5)] + [item(i) for i in range(3, 8)]

    def build(self, items):
        return gs.build_summary({"items": items}, self.cands, "m", "h", NOW)

    def good(self):
        return [model_item(3), model_item(1), model_item(4), model_item(5)]

    def test_one_cve_three_news_cve_first(self):
        out = self.build(self.good())
        self.assertEqual([e["id"] for e in out["items"]], ["id1", "id3", "id4", "id5"])
        self.assertEqual(out["generatedAt"], "2026-12-12T10:00:00Z")

    def test_links_come_from_feed_not_model(self):
        items = self.good()
        items[0]["sourceUrl"] = "https://evil.example"
        out = self.build(items)
        self.assertEqual(out["items"][1]["sourceUrl"], "https://example.com/3")

    def test_two_cves_rejected(self):
        with self.assertRaises(ValueError):
            self.build([model_item(1), model_item(2), model_item(3), model_item(4)])

    def test_zero_cves_rejected(self):
        with self.assertRaises(ValueError):
            self.build([model_item(3), model_item(4), model_item(5), model_item(6)])

    def test_hallucinated_and_duplicate_ids_dropped(self):
        with self.assertRaises(ValueError):
            self.build([model_item(1), model_item(3), model_item(3), model_item(99)])

    def test_missing_field_drops_item(self):
        items = self.good()
        items[2]["why"] = ""
        with self.assertRaises(ValueError):
            self.build(items)

    def test_wrong_item_count_rejected(self):
        with self.assertRaises(ValueError):
            self.build(self.good() + [model_item(6)])

    def test_text_is_truncated(self):
        items = self.good()
        items[1]["why"] = "x" * 5000
        out = self.build(items)
        self.assertEqual(len(out["items"][0]["why"]), gs.FIELD_LIMITS["why"])


class PromptTests(unittest.TestCase):
    def test_prompt_contains_ids_and_kev_flag(self):
        p = gs.build_user_prompt([item(1, cveId="CVE-1", cvssScore=9.0, isKev=True)])
        self.assertIn("[id=id1]", p)
        self.assertIn("ACTIVELY EXPLOITED", p)


if __name__ == "__main__":
    unittest.main()
