import pandas as pd
from dateutil import parser


def kev_to_df(kev_json: dict) -> pd.DataFrame:
    recs = kev_json.get("vulnerabilities", [])
    df = pd.DataFrame.from_records(recs)
    if not df.empty:
        df["dateAdded"] = pd.to_datetime(df["dateAdded"], errors="coerce")
    return df


def cves_to_df(cves_json: dict) -> pd.DataFrame:
    items = cves_json.get("CVE_Items", [])
    rows = []
    for it in items:
        cve = it.get("cve", {}).get("CVE_data_meta", {}).get("ID")
        pub = it.get("publishedDate") or it.get("published")
        sev = (it.get("impact", {})
                 .get("baseMetricV3", {})
                 .get("cvssV3", {})
                 .get("baseSeverity"))
        vendor = it.get("vendor")
        product = it.get("product")
        rows.append({"cve": cve, "published": pub, "severity": sev, "vendor": vendor, "product": product})
    df = pd.DataFrame(rows)
    if not df.empty:
        df["published"] = pd.to_datetime(df["published"], errors="coerce")
        df["week"] = df["published"].dt.to_period("W").dt.start_time
    return df


def advisories_to_df(items: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(items)
    if not df.empty:
        df["published"] = pd.to_datetime(df["published"], errors="coerce")
    return df
