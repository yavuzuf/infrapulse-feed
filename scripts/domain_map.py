"""Maps a CVE (description + affected product text) to one of the configured domains (config/domain.json)."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pulse_config import load_config  # noqa: E402

_CVE = load_config().get("cve", {})
# (domain, sub tag, keywords). First match wins, so more specific domains come first.
DOMAIN_RULES = [(r["category"], r["subTag"], r["keywords"]) for r in _CVE.get("rules", [])]
DEFAULT_DOMAIN = _CVE.get("defaultCategory", "")
DEFAULT_TAG = _CVE.get("defaultSubTag", "")

_COMPILED = [
    (domain, tag, re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(k) for k in kws) + r")(?![a-z0-9])", re.I))
    for domain, tag, kws in DOMAIN_RULES
]


def map_domain(text: str, default: str = None, default_tag: str = None):
    """Returns (category, subTag) for free text such as a CVE description plus CPE strings."""
    default = default or DEFAULT_DOMAIN
    default_tag = default_tag or DEFAULT_TAG
    haystack = text or ""
    for domain, tag, pattern in _COMPILED:
        if pattern.search(haystack):
            return domain, tag
    return default, default_tag
