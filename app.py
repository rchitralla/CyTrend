# app.py
import os, time, requests, math, tldextract
import pandas as pd
import streamlit as st
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

# Load from .env (local) or st.secrets (Streamlit Cloud)
load_dotenv()
try:
    # Try Streamlit secrets first (for Streamlit Cloud)
    OTX_KEY = st.secrets.get("OTX_API_KEY", os.getenv("OTX_API_KEY"))
    IPINFO_TOKEN = st.secrets.get("IPINFO_TOKEN", os.getenv("IPINFO_TOKEN"))
except Exception:
    # Fall back to environment variables
    OTX_KEY = os.getenv("OTX_API_KEY")
    IPINFO_TOKEN = os.getenv("IPINFO_TOKEN")

BASE = "https://otx.alienvault.com/api/v1"
HEADERS = {"X-OTX-API-KEY": OTX_KEY or "", "User-Agent": "CommonThreatsRT/1.0"}

st.set_page_config(page_title="Common Threats — Live", layout="wide")
st.title("🔴 Common Threats — Near-Real-Time (OTX)")
st.caption("Counts from latest OTX pulses. Refresh interval is configurable below. No binaries fetched; IoCs only.")

# Show API key status
if OTX_KEY:
    st.sidebar.success("✅ OTX API Key loaded")
else:
    st.sidebar.warning("⚠️ No OTX API Key (using public access)")

# --------------------------
# Fetch latest pulses + IoCs
# --------------------------
def get_pulses_page(page: int = 1):
    # Use subscribed for authenticated, activity for public
    if OTX_KEY:
        url = f"{BASE}/pulses/subscribed?page={page}&limit=50"
    else:
        # For public access without API key, use the activity endpoint
        url = f"{BASE}/pulses/activity?page={page}&limit=50"

    try:
        r = requests.get(url, headers=HEADERS, timeout=20)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.HTTPError as e:
        st.error(f"❌ HTTP Error {e.response.status_code}")
        st.error(f"URL: {url}")
        st.error(f"Response: {e.response.text[:500]}")
        # Fallback: try without page parameter
        if "page=" in url:
            try:
                fallback_url = url.split("?")[0]
                st.info(f"Trying fallback URL: {fallback_url}")
                r2 = requests.get(fallback_url, headers=HEADERS, timeout=20)
                r2.raise_for_status()
                return r2.json()
            except:
                pass
        raise
    except Exception as e:
        st.error(f"❌ Error: {str(e)}")
        raise

@st.cache_data(ttl=60)
def fetch_iocs(hours_back: int = 24, max_pages: int = 5) -> pd.DataFrame:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_back)
    rows = []
    for p in range(1, max_pages + 1):
        data = get_pulses_page(page=p)
        results = data.get("results", [])
        if not results:
            break
        for pulse in results:
            # Try modified then created
            ts_str = pulse.get("modified") or pulse.get("created")
            if not ts_str:
                continue
            try:
                # Parse timestamp and ensure it's timezone-aware
                if ts_str.endswith("Z"):
                    ts_str = ts_str[:-1] + "+00:00"
                ts = datetime.fromisoformat(ts_str)
                # Ensure cutoff and ts are both timezone-aware for comparison
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except Exception:
                continue
            # Stop if pulse older than cutoff (pages are time-sorted)
            if ts < cutoff:
                return pd.DataFrame(rows)

            tags = pulse.get("tags") or []
            pulse_id = pulse.get("id")
            author = (pulse.get("author") or {}).get("username")
            for ind in pulse.get("indicators", []):
                indicator = ind.get("indicator")
                itype = (ind.get("type") or "").lower()
                first_seen = ind.get("firstSeen")
                last_seen  = ind.get("lastSeen")

                rows.append({
                    "pulse_id": pulse_id,
                    "pulse_time": ts,
                    "author": author,
                    "indicator": indicator,
                    "indicator_type": itype,
                    "tags": ", ".join(tags) if tags else None,
                    "first_seen": first_seen,
                    "last_seen": last_seen
                })
    return pd.DataFrame(rows)

def enrich_ipinfo(ip: str):
    if not IPINFO_TOKEN:
        return None, None, None
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json?token={IPINFO_TOKEN}", timeout=8)
        if r.status_code != 200:
            return None, None, None
        j = r.json()
        country = j.get("country")
        org = j.get("org")
        asn = (org.split()[0] if isinstance(org, str) and org.startswith("AS") else None)
        return country, org, asn
    except Exception:
        return None, None, None

def extract_domain(url_or_domain: str):
    try:
        ext = tldextract.extract(url_or_domain)
        if not ext.domain:
            return None
        return ".".join([p for p in [ext.domain, ext.suffix] if p])
    except Exception:
        return None

# --------------------------
# UI Controls
# --------------------------
col1, col2, col3 = st.columns([1,1,2])
with col1:
    hours = st.slider("Look-back window (hours)", 1, 72, 24)
with col2:
    max_pages = st.slider("Max pages to pull", 1, 15, 6)
with col3:
    st.write("**Refresh:** Data cache auto-expires every 60s. Use the button to force refresh.")
if st.button("🔁 Force refresh now"):
    fetch_iocs.clear()

# --------------------------
# Load + preprocess
# --------------------------
df = fetch_iocs(hours_back=hours, max_pages=max_pages)
st.subheader(f"Fetched indicators: {len(df)}")
st.caption("Source: OTX public pulses (time-sorted). Auth key used for header if provided.")

if df.empty:
    st.info("No indicators in the selected window. Increase look-back or pages.")
    st.stop()

# Optional quick enrichment for IP indicators (kept light)
want_geo = st.toggle("Enrich IPs with ipinfo (country/ASN)", value=False, help="Uses IPINFO_TOKEN if set; may slow things slightly.")
if want_geo:
    ips = df[df["indicator_type"].str.contains("ip", na=False)].copy()
    if not ips.empty:
        countries, orgs, asns = [], [], []
        for ip in ips["indicator"]:
            c, o, a = enrich_ipinfo(ip)
            countries.append(c); orgs.append(o); asns.append(a)
        ips["country"] = countries; ips["asn"] = asns; ips["org"] = orgs
        df = df.merge(ips[["indicator", "country", "asn", "org"]], on="indicator", how="left")

# Light normalization for URL/domain counts
is_url = df["indicator_type"].str.contains("url", na=False)
df.loc[is_url, "domain"] = df.loc[is_url, "indicator"].apply(extract_domain)

# --------------------------
# KPIs
# --------------------------
k1, k2, k3, k4 = st.columns(4)
k1.metric("Unique indicators", df["indicator"].nunique())
k2.metric("Indicator types", df["indicator_type"].nunique())
k3.metric("Unique pulses", df["pulse_id"].nunique())
k4.metric("Time span", f"{df['pulse_time'].min().strftime('%Y-%m-%d %H:%M')} → {df['pulse_time'].max().strftime('%Y-%m-%d %H:%M')} UTC")

# --------------------------
# "Most common right now" views
# --------------------------
st.markdown("### Top Indicator Types")
top_types = (df
             .groupby("indicator_type", dropna=True)
             .size()
             .reset_index(name="count")
             .sort_values("count", ascending=False)
             .head(10))
st.bar_chart(top_types.set_index("indicator_type"))

st.markdown("### Top Malware/Threat Tags (from pulses)")
tags_series = (df["tags"].dropna()
               .str.split(",")
               .explode()
               .str.strip())
top_tags = (tags_series[tags_series != ""]
            .value_counts()
            .reset_index())
top_tags.columns = ["tag","count"]
st.bar_chart(top_tags.set_index("tag").head(15))

c1, c2 = st.columns(2)
with c1:
    st.markdown("### Top Domains (from URLs)")
    dom = (df.dropna(subset=["domain"])
             .groupby("domain")
             .size()
             .reset_index(name="count")
             .sort_values("count", ascending=False)
             .head(15))
    st.dataframe(dom, use_container_width=True)
with c2:
    st.markdown("### Top IP Countries (if enriched)")
    if "country" in df.columns:
        cc = (df.dropna(subset=["country"])
                .groupby("country")
                .size()
                .reset_index(name="count")
                .sort_values("count", ascending=False)
                .head(15))
        st.dataframe(cc, use_container_width=True)
    else:
        st.info("Enable enrichment to see country breakdown.")

st.markdown("### Latest Indicators")
st.dataframe(df.sort_values("pulse_time", ascending=False)
               .head(250)
               .loc[:, ["pulse_time","indicator_type","indicator","tags","country","asn"]],
            use_container_width=True)
