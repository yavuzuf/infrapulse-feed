import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import generate_summary as gs  # noqa: E402
import init_topic  # noqa: E402
import pulse_config as pc  # noqa: E402


def good_config():
    return {
        "slug": "demo", "name": "Demo Pulse", "shortName": "Demo", "repo": "me/demo-pulse-feed",
        "audience": "demo", "workflowName": "Update Demo Feed", "pageTitle": "Demo",
        "categories": [{"name": "A", "color": "sky", "icon": "cloud"}, {"name": "B", "color": "rose", "icon": "lock"}],
        "sources": [{"category": "A", "subTag": "x", "name": "S", "type": "Vendor", "url": "https://e.com/feed"}],
        "cve": {"enabled": False},
    }


class ConfigValidationTests(unittest.TestCase):
    def test_repo_config_is_valid(self):
        cfg = pc.load_config(fresh=True)
        self.assertTrue(cfg["categories"])
        self.assertTrue(cfg["sources"])

    def test_good_config_passes(self):
        pc._check(good_config())

    def check_fails(self, mutate):
        cfg = good_config()
        mutate(cfg)
        with self.assertRaises(pc.ConfigError):
            pc._check(cfg)

    def test_missing_key(self):
        self.check_fails(lambda c: c.pop("audience"))

    def test_bad_repo(self):
        self.check_fails(lambda c: c.update(repo="nope"))

    def test_duplicate_category(self):
        self.check_fails(lambda c: c["categories"].append(dict(c["categories"][0])))

    def test_bad_color_and_icon(self):
        self.check_fails(lambda c: c["categories"][0].update(color="pink"))
        self.check_fails(lambda c: c["categories"][0].update(icon="rocket"))

    def test_source_with_unknown_category(self):
        self.check_fails(lambda c: c["sources"][0].update(category="Z"))

    def test_source_with_bad_type_or_url(self):
        self.check_fails(lambda c: c["sources"][0].update(type="Blog"))
        self.check_fails(lambda c: c["sources"][0].update(url="ftp://x"))

    def test_cve_default_category_must_exist(self):
        self.check_fails(lambda c: c.update(cve={"enabled": True, "defaultCategory": "Z", "rules": []}))


class InitTopicTests(unittest.TestCase):
    def test_workflow_name_patched_once(self):
        text = "name: Old\non:\n  workflow_dispatch:\njobs:\n  a:\n    name: keep\n"
        out = init_topic.patch_workflow_name(text, "Update Demo Feed")
        self.assertTrue(out.startswith("name: Update Demo Feed\n"))
        self.assertIn("    name: keep", out)

    def test_workflow_name_rejects_injection(self):
        with self.assertRaises(ValueError):
            init_topic.patch_workflow_name("name: x\n", "a\nrun: evil")

    def test_readme_mentions_topic_and_cve_state(self):
        cfg = good_config()
        readme = init_topic.render_readme(cfg)
        self.assertIn("Demo Pulse", readme)
        self.assertIn("disabled for this topic", readme)
        self.assertNotIn("InfraPulse Ops", readme)


class NoCveSummaryTests(unittest.TestCase):
    def test_four_stories_and_no_cve_allowed(self):
        cands = [{"id": f"id{i}", "headline": "h", "category": "A", "sourceName": "S",
                  "sourceUrl": f"https://e.com/{i}", "date": "2026-12-12"} for i in range(6)]
        out = [{"id": f"id{i}", "headline": "h", "why": "w", "action": "a"} for i in range(4)]
        import datetime
        now = datetime.datetime(2026, 12, 12, tzinfo=datetime.timezone.utc)
        with mock.patch.object(gs, "CVE_ITEMS", 0), mock.patch.object(gs, "TOTAL_ITEMS", 4):
            res = gs.build_summary({"items": out}, cands, "m", "h", now)
            self.assertEqual(len(res["items"]), 4)


if __name__ == "__main__":
    unittest.main()
