import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import generate_summary as gs  # noqa: E402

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
    def test_kev_and_high_cvss_rank_first(self):
        news = [item(1), item(2, cvssScore=9.1, cveId="CVE-1"), item(3, cvssScore=8.5, cveId="CVE-2", isKev=True)]
        ids = [c["id"] for c in gs.select_candidates(news, NOW.date())]
        self.assertEqual(ids, ["id3", "id2", "id1"])

    def test_old_items_excluded_when_recent_exist(self):
        news = [item(1), item(2, date="2026-11-01")]
        self.assertEqual([c["id"] for c in gs.select_candidates(news, NOW.date())], ["id1"])

    def test_falls_back_to_archive_when_nothing_recent(self):
        news = [item(1, date="2026-11-01")]
        self.assertEqual(len(gs.select_candidates(news, NOW.date())), 1)

    def test_capped(self):
        news = [item(i) for i in range(100)]
        self.assertEqual(len(gs.select_candidates(news, NOW.date())), gs.MAX_CANDIDATES)


class BuildSummaryTests(unittest.TestCase):
    def setUp(self):
        self.cands = [item(i) for i in range(1, 7)]

    def build(self, items):
        return gs.build_summary({"items": items}, self.cands, "m", "h", NOW)

    def test_links_come_from_feed_not_model(self):
        out = self.build([model_item(1, sourceUrl="https://evil.example"), model_item(2), model_item(3)])
        self.assertEqual(out["items"][0]["sourceUrl"], "https://example.com/1")
        self.assertEqual(out["generatedAt"], "2026-12-12T10:00:00Z")

    def test_hallucinated_and_duplicate_ids_dropped(self):
        with self.assertRaises(ValueError):
            self.build([model_item(1), model_item(1), model_item(99), model_item(2)])  # only 2 valid

    def test_missing_field_drops_item(self):
        with self.assertRaises(ValueError):
            self.build([model_item(1), model_item(2), model_item(3, why="")])

    def test_too_many_items_rejected(self):
        with self.assertRaises(ValueError):
            self.build([model_item(i) for i in range(1, 7)])

    def test_text_is_truncated(self):
        out = self.build([model_item(1, why="x" * 5000), model_item(2), model_item(3)])
        self.assertEqual(len(out["items"][0]["why"]), gs.FIELD_LIMITS["why"])


class PromptTests(unittest.TestCase):
    def test_prompt_contains_ids_and_kev_flag(self):
        p = gs.build_user_prompt([item(1, cveId="CVE-1", cvssScore=9.0, isKev=True)])
        self.assertIn("[id=id1]", p)
        self.assertIn("ACTIVELY EXPLOITED", p)


if __name__ == "__main__":
    unittest.main()
