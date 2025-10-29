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
st.caption("Track cybersecurity threats as they emerge from the global security community. This dashboard shows you what malicious activity is being reported right now.")

# Sidebar: Status and Help
st.sidebar.header("📊 Dashboard Status")
if OTX_KEY:
    st.sidebar.success("✅ OTX API Key loaded")
    # Fetch user profile info
    try:
        user_resp = requests.get(f"{BASE}/user/me", headers=HEADERS, timeout=5)
        if user_resp.status_code == 200:
            user_data = user_resp.json()
            with st.sidebar.expander("👤 Your OTX Profile"):
                st.write(f"**Username**: {user_data.get('username', 'N/A')}")
                st.write(f"**Member since**: {user_data.get('member_since', 'N/A')[:10]}")
                st.write(f"**Follower count**: {user_data.get('follower_count', 0)}")
                st.write(f"**Subscriptions**: {user_data.get('subscription_count', 0)}")
    except:
        pass
else:
    st.sidebar.warning("⚠️ No OTX API Key (using public access)")

# Add glossary/help section
with st.sidebar.expander("❓ What am I looking at?"):
    st.markdown("""
    **Threat Pulses**: Reports from security researchers about active threats
    (like a "news article" about malicious activity)

    **Indicators**: Specific items to watch for:
    - **IP addresses**: Computer locations used by attackers
    - **Domains/URLs**: Suspicious websites
    - **File hashes**: Digital fingerprints of malicious files

    **Tags**: Categories like ransomware, phishing, malware families

    **Why this matters**: If you see activity from these indicators in your logs,
    it could mean you're under attack or already compromised.
    """)

with st.sidebar.expander("🔍 How to use this"):
    st.markdown("""
    1. **Adjust the time window** to see recent or historical threats
    2. **Look for patterns** in top tags and countries
    3. **Export data** (below) to share with your security team
    4. **Search for specific indicators** to check if something is known malicious
    """)

# Add pulse search feature
with st.sidebar.expander("🔍 Search Threat Pulses"):
    st.caption("Search OTX for pulses containing specific keywords")
    search_query = st.text_input("Search keyword (e.g., 'ransomware', 'APT28'):", key="pulse_search")
    if st.button("Search Pulses", key="btn_pulse_search"):
        if search_query:
            with st.spinner(f"Searching for '{search_query}'..."):
                try:
                    r = requests.get(f"{BASE}/search/pulses",
                                   params={"q": search_query, "limit": 10},
                                   headers=HEADERS, timeout=10)
                    if r.status_code == 200:
                        results = r.json().get("results", [])
                        if results:
                            st.success(f"✅ Found {len(results)} pulses")
                            for pulse in results[:5]:
                                st.markdown(f"**{pulse.get('name')}**")
                                st.caption(f"By: {pulse.get('author_name')} | {pulse.get('indicator_count', 0)} indicators")
                                if pulse.get('description'):
                                    st.write(pulse['description'][:200] + "...")
                                st.markdown("---")
                        else:
                            st.info("No pulses found for this search")
                    else:
                        st.warning("Search failed or requires API key")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

# Add indicator lookup feature with enhanced details
with st.sidebar.expander("🔎 Lookup Specific Indicator"):
    lookup_type = st.selectbox("Type:", ["IPv4", "Domain", "URL", "File Hash"])
    lookup_value = st.text_input("Enter value to lookup:", key="indicator_lookup")
    show_details = st.checkbox("Show malware analysis", value=False)

    if st.button("Search OTX", key="btn_indicator_search"):
        if lookup_value:
            with st.spinner(f"Searching for {lookup_value}..."):
                try:
                    type_map = {
                        "IPv4": "IPv4",
                        "Domain": "domain",
                        "URL": "url",
                        "File Hash": "file"
                    }
                    indicator_type = type_map[lookup_type]

                    # Get general info
                    r = requests.get(f"{BASE}/indicators/{indicator_type}/{lookup_value}/general",
                                   headers=HEADERS, timeout=10)
                    if r.status_code == 200:
                        data = r.json()
                        st.success(f"✅ Found in OTX database!")

                        pulse_info = data.get("pulse_info", {})
                        st.write(f"**Pulse Count**: {pulse_info.get('count', 0)}")

                        if pulse_info.get('pulses'):
                            st.write("**Recent Pulses**:")
                            for p in pulse_info['pulses'][:3]:
                                st.caption(f"• {p.get('name', 'Unknown')}")

                        # Get malware analysis if requested
                        if show_details:
                            try:
                                mal_r = requests.get(f"{BASE}/indicators/{indicator_type}/{lookup_value}/malware",
                                                   headers=HEADERS, timeout=10)
                                if mal_r.status_code == 200:
                                    malware = mal_r.json()
                                    if malware.get('data'):
                                        st.write("**Malware Analysis**:")
                                        for m in malware['data'][:3]:
                                            st.caption(f"🦠 {m.get('detections', {}).get('avast', 'Unknown malware')}")
                            except:
                                pass
                    else:
                        st.info("Not found in OTX (could be benign or not yet reported)")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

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
st.markdown("---")
st.subheader("⚙️ Settings")
st.caption("**For non-technical users**: Adjust how far back in time you want to look and how much data to load. More data = slower loading but more complete picture.")

col1, col2, col3 = st.columns([1,1,2])
with col1:
    hours = st.slider("Look-back window (hours)", 1, 72, 24,
                     help="How far back in time to search for threats (1 = last hour, 24 = last day, 72 = last 3 days)")
with col2:
    max_pages = st.slider("Max pages to pull", 1, 15, 6,
                         help="How many pages of threat reports to fetch (higher = more data but slower)")
with col3:
    st.write("**Auto-refresh**: Data updates every 60 seconds automatically")
if st.button("🔁 Force refresh now"):
    fetch_iocs.clear()
    st.rerun()

# --------------------------
# Load + preprocess
# --------------------------
st.markdown("---")
with st.spinner("🔄 Fetching latest threat intelligence..."):
    df = fetch_iocs(hours_back=hours, max_pages=max_pages)

st.success(f"✅ **Loaded {len(df):,} threat indicators** from the OTX community")
st.caption("💡 **What this means**: These are suspicious items (IPs, websites, files) that security researchers have flagged as potentially malicious in your selected time window.")

if df.empty:
    st.warning("⚠️ No indicators found in this time window. Try:")
    st.markdown("- Increasing the look-back window (slider above)")
    st.markdown("- Increasing max pages to pull")
    st.markdown("- Checking your internet connection")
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
st.markdown("---")
st.subheader("📈 Key Metrics")
st.caption("**Quick summary**: How many threats were found and what time period they cover")

k1, k2, k3, k4 = st.columns(4)
k1.metric("Unique indicators", df["indicator"].nunique(),
         help="Total number of different suspicious items (IPs, domains, etc.)")
k2.metric("Indicator types", df["indicator_type"].nunique(),
         help="How many different categories (IP, domain, URL, file hash, etc.)")
k3.metric("Unique pulses", df["pulse_id"].nunique(),
         help="Number of threat reports from security researchers")
k4.metric("Time span", f"{df['pulse_time'].min().strftime('%Y-%m-%d %H:%M')} → {df['pulse_time'].max().strftime('%Y-%m-%d %H:%M')} UTC",
         help="Oldest to newest threat report in this dataset")

# Export functionality
st.markdown("---")
col_exp1, col_exp2 = st.columns([3, 1])
with col_exp1:
    st.subheader("💾 Export Data")
    st.caption("**For sharing**: Download this data to share with your security team or import into other tools")
with col_exp2:
    csv = df.to_csv(index=False).encode('utf-8')
    st.download_button(
        label="📥 Download CSV",
        data=csv,
        file_name=f"cytrend_indicators_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
        mime="text/csv",
        help="Download all indicators as a CSV file"
    )

# --------------------------
# Events Timeline
# --------------------------
if OTX_KEY:
    st.markdown("---")
    st.subheader("📅 Recent Pulse Activity Timeline")
    st.caption("💡 **Latest updates**: Shows the most recent changes and additions to threat intelligence pulses")

    try:
        events_resp = requests.get(f"{BASE}/pulses/events", headers=HEADERS, timeout=10)
        if events_resp.status_code == 200:
            events = events_resp.json().get("results", [])[:10]
            if events:
                for event in events:
                    event_time = event.get("created", "")
                    if event_time:
                        try:
                            evt_dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
                            time_ago = datetime.now(timezone.utc) - evt_dt
                            if time_ago.days > 0:
                                time_str = f"{time_ago.days}d ago"
                            elif time_ago.seconds > 3600:
                                time_str = f"{time_ago.seconds // 3600}h ago"
                            else:
                                time_str = f"{time_ago.seconds // 60}m ago"
                        except:
                            time_str = "recently"

                        action = event.get("action", "updated")
                        pulse_name = event.get("object_title", "Unknown pulse")
                        author = event.get("author", {}).get("username", "Unknown")

                        col_timeline1, col_timeline2 = st.columns([1, 5])
                        with col_timeline1:
                            st.caption(f"⏰ {time_str}")
                        with col_timeline2:
                            if action == "create":
                                st.write(f"🆕 **New pulse**: {pulse_name}")
                            elif action == "modify":
                                st.write(f"📝 **Updated**: {pulse_name}")
                            else:
                                st.write(f"🔄 **{action}**: {pulse_name}")
                            st.caption(f"by {author}")
                        st.markdown("---")
            else:
                st.info("No recent events available")
    except Exception as e:
        st.info("Events timeline unavailable (requires OTX API key)")

# --------------------------
# "Most common right now" views
# --------------------------
st.markdown("---")
st.subheader("🔥 What's Trending Right Now")
st.caption("**What to look for**: These charts show which types of threats are most common currently. If you see unusual spikes, it might indicate an ongoing campaign.")

st.markdown("#### Top Indicator Types")
st.caption("💡 Shows what types of malicious items are being reported most (IPs, domains, file hashes, etc.)")
top_types = (df
             .groupby("indicator_type", dropna=True)
             .size()
             .reset_index(name="count")
             .sort_values("count", ascending=False)
             .head(10))
st.bar_chart(top_types.set_index("indicator_type"))

st.markdown("#### Top Malware/Threat Tags")
st.caption("💡 These are labels security researchers use to categorize threats (e.g., 'ransomware', 'phishing', specific malware names). High counts mean active campaigns.")
tags_series = (df["tags"].dropna()
               .str.split(",")
               .explode()
               .str.strip())
top_tags = (tags_series[tags_series != ""]
            .value_counts()
            .reset_index())
top_tags.columns = ["tag","count"]
st.bar_chart(top_tags.set_index("tag").head(15))

st.markdown("---")
c1, c2 = st.columns(2)
with c1:
    st.markdown("#### 🌐 Top Malicious Domains")
    st.caption("💡 Websites most frequently flagged as malicious. Avoid visiting these!")
    dom = (df.dropna(subset=["domain"])
             .groupby("domain")
             .size()
             .reset_index(name="count")
             .sort_values("count", ascending=False)
             .head(15))
    if not dom.empty:
        st.dataframe(dom, use_container_width=True)
    else:
        st.info("No domain data in current selection")
with c2:
    st.markdown("#### 🗺️ Top Attack Source Countries")
    st.caption("💡 Where malicious IPs are located geographically (requires IP enrichment toggle above)")
    if "country" in df.columns:
        cc = (df.dropna(subset=["country"])
                .groupby("country")
                .size()
                .reset_index(name="count")
                .sort_values("count", ascending=False)
                .head(15))
        if not cc.empty:
            st.dataframe(cc, use_container_width=True)
        else:
            st.info("No country data available")
    else:
        st.info("Enable 'Enrich IPs with ipinfo' toggle above to see country breakdown")

st.markdown("---")
st.subheader("📋 Full Indicator List")
st.caption("**Raw data**: All indicators in chronological order. Use this to search for specific items or copy data for your security tools.")

# Add search filter
search_filter = st.text_input("🔍 Filter indicators (search by IP, domain, tag, etc.):", "")
filtered_df = df
if search_filter:
    filtered_df = df[
        df["indicator"].str.contains(search_filter, case=False, na=False) |
        df["tags"].str.contains(search_filter, case=False, na=False) |
        df["indicator_type"].str.contains(search_filter, case=False, na=False)
    ]
    st.info(f"Showing {len(filtered_df)} of {len(df)} indicators matching '{search_filter}'")

# Show the dataframe with proper column selection
display_cols = ["pulse_time", "indicator_type", "indicator", "tags"]
if "country" in filtered_df.columns:
    display_cols.extend(["country", "asn"])

st.dataframe(
    filtered_df.sort_values("pulse_time", ascending=False)
        .head(500)
        .loc[:, display_cols],
    use_container_width=True,
    height=400
)

st.caption(f"Showing up to 500 most recent indicators. Use download button above to get full dataset ({len(df):,} total indicators).")
