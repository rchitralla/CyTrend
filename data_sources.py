import json
import os
from datetime import datetime, timedelta
from dateutil import parser
import requests
import feedparser

DEF_TIMEOUT = 20

class SourceError(Exception):
    pass


def _safe_get(url: str, headers: dict | None = None, params: dict | None = None):
    try:
        r = requests.get(url, headers=headers, params=params, timeout=DEF_TIMEOUT)
        r.raise_for_status()
        return r
    except Exception as e:
        raise SourceError(str(e))


# --- KEV (Known Exploited Vulnerabilities) ---

def load_kev_json(url: str | None = None, sample_path: str = "sample_data/cisa_kev_sample.json"):
    if url:
        try:
            return _safe_get(url).json()
        except Exception:
            pass
    with open(sample_path, "r", encoding="utf-8") as f:
        return json.load(f)


# --- NVD CVEs (recent) ---

def load_recent_cves(nvd_api_key: str | None = None, sample_path: str = "sample_data/cves_sample.json"):
    # Prefer public recent feed or NVD API if key provided; fallback to sample.
    headers = {"apiKey": nvd_api_key} if nvd_api_key else {}
    url = "https://example-nvd-endpoint/recent.json"  # placeholder for README; keep sample fallback
    try:
        resp = _safe_get(url, headers=headers)
        return resp.json()
    except Exception:
        with open(sample_path, "r", encoding="utf-8") as f:
            return json.load(f)


# --- Advisory feeds (RSS/Atom) ---

def load_advisories(feed_urls: list[str]):
    items = []
    for u in feed_urls:
        try:
            fp = feedparser.parse(u)
            for e in fp.entries:
                items.append({
                    "source": fp.feed.get("title", u),
                    "title": e.get("title"),
                    "link": e.get("link"),
                    "published": e.get("published", e.get("updated")),
                    "summary": e.get("summary", ""),
                })
        except Exception:
            continue
    return items
