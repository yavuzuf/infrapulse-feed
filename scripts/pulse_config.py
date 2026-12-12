"""Loads and validates config/domain.json, the single source of truth for everything topic-specific.

The collector, validator, summary generator and front-end build all read this file, so a new
topic feed is created by replacing config/domain.json (see the pulse-forge skill) instead of
editing code.
"""
import json
import os

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "domain.json")

SOURCE_TYPES = {"Vendor", "Independent"}
COLORS = {
    "sky", "indigo", "cyan", "violet", "emerald", "rose", "amber",
    "fuchsia", "orange", "teal", "blue", "lime", "yellow", "purple",
}
ICONS = {
    "database", "cloud", "cube", "swap", "chip", "lock", "server",
    "bolt", "building", "disk", "globe", "chart", "refresh", "code",
}
REQUIRED_KEYS = ("slug", "name", "shortName", "repo", "audience", "categories", "sources")

_cache = {}


class ConfigError(ValueError):
    pass


def _check(cfg: dict) -> None:
    missing = [k for k in REQUIRED_KEYS if k not in cfg]
    if missing:
        raise ConfigError(f"config is missing keys: {missing}")
    if "/" not in cfg["repo"]:
        raise ConfigError("repo must look like 'owner/name'")

    names = [c.get("name") for c in cfg["categories"]]
    if not names or len(set(names)) != len(names) or not all(isinstance(n, str) and n for n in names):
        raise ConfigError("categories must be a non-empty list of unique names")
    for c in cfg["categories"]:
        if c.get("color") not in COLORS:
            raise ConfigError(f"category {c['name']!r}: color must be one of {sorted(COLORS)}")
        if c.get("icon") not in ICONS:
            raise ConfigError(f"category {c['name']!r}: icon must be one of {sorted(ICONS)}")

    if not cfg["sources"]:
        raise ConfigError("sources must not be empty")
    for s in cfg["sources"]:
        if s.get("category") not in names:
            raise ConfigError(f"source {s.get('name')!r} uses unknown category {s.get('category')!r}")
        if s.get("type") not in SOURCE_TYPES:
            raise ConfigError(f"source {s.get('name')!r}: type must be one of {sorted(SOURCE_TYPES)}")
        if not str(s.get("url", "")).startswith(("http://", "https://")):
            raise ConfigError(f"source {s.get('name')!r}: url must be http(s)")

    cve = cfg.get("cve") or {}
    if cve.get("enabled"):
        if cve.get("defaultCategory") not in names:
            raise ConfigError("cve.defaultCategory must be one of the categories")
        for rule in cve.get("rules", []):
            if rule.get("category") not in names:
                raise ConfigError(f"cve rule uses unknown category {rule.get('category')!r}")


def load_config(path: str = None, fresh: bool = False) -> dict:
    path = os.path.abspath(path or CONFIG_PATH)
    if not fresh and path in _cache:
        return _cache[path]
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from None
    _check(cfg)
    cfg.setdefault("cve", {"enabled": False})
    _cache[path] = cfg
    return cfg


def category_names(cfg: dict) -> set:
    return {c["name"] for c in cfg["categories"]}


def cve_enabled(cfg: dict) -> bool:
    return bool(cfg.get("cve", {}).get("enabled"))


def min_cvss(cfg: dict) -> float:
    return float(cfg.get("cve", {}).get("minCvss", 8.0))


if __name__ == "__main__":
    c = load_config(fresh=True)
    print(f"config OK: {c['name']} ({len(c['categories'])} categories, {len(c['sources'])} sources, "
          f"CVE {'on' if cve_enabled(c) else 'off'})")
