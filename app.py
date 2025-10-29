import os
import streamlit as st
import pandas as pd
from data_sources import load_recent_cves, load_kev_json, load_advisories
from transforms import cves_to_df, kev_to_df, advisories_to_df
from visuals import line_cves_over_time, bar_severity, bar_top_vendors

st.set_page_config(page_title="CyTrend — Cybersecurity Trends", layout="wide")
st.title("🔒 CyTrend — Cybersecurity Trends")
st.caption("Public data, ethical use only. This dashboard is for education and research.")

# --- Load config ---
settings = {"api": {}, "feeds": {"urls": []}}
if os.path.exists("settings.toml"):
    try:
        import tomllib  # Python 3.11+
        with open("settings.toml", "rb") as f:
            settings = tomllib.load(f)
    except ImportError:
        # Fallback for Python < 3.11
        import tomli
        with open("settings.toml", "rb") as f:
            settings = tomli.load(f)

# --- Side panel ---
st.sidebar.header("Data Sources")
show_cves = st.sidebar.checkbox("Recent CVEs", True)
show_kev = st.sidebar.checkbox("Known Exploited Vulns (KEV)", True)
show_adv = st.sidebar.checkbox("Advisories", True)

# --- CVEs ---
if show_cves:
    st.subheader("Recent Vulnerabilities (CVEs)")
    cves_raw = load_recent_cves(settings.get("api", {}).get("nvd_api_key"))
    cves_df = cves_to_df(cves_raw)

    col1, col2 = st.columns(2)
    fig1 = line_cves_over_time(cves_df)
    fig2 = bar_severity(cves_df)
    if fig1: col1.plotly_chart(fig1, use_container_width=True)
    if fig2: col2.plotly_chart(fig2, use_container_width=True)

    fig3 = bar_top_vendors(cves_df, n=8)
    if fig3: st.plotly_chart(fig3, use_container_width=True)

    st.dataframe(cves_df.sort_values("published", ascending=False).head(50))

# --- KEV ---
if show_kev:
    st.subheader("Known Exploited Vulnerabilities (KEV)")
    kev_url = st.text_input("KEV JSON URL (leave blank to use sample)", "")
    kev_raw = load_kev_json(kev_url or None)
    kev_df = kev_to_df(kev_raw)
    st.dataframe(kev_df.sort_values("dateAdded", ascending=False).head(50))

# --- Advisories ---
if show_adv:
    st.subheader("Vendor Advisories")
    feeds = settings.get("feeds", {}).get("urls", [])
    feed_list = st.text_area("Feed URLs (one per line)", value="\n".join(feeds))
    feed_urls = [u.strip() for u in feed_list.splitlines() if u.strip()]
    adv = advisories_to_df(load_advisories(feed_urls)) if feed_urls else pd.DataFrame()
    if not adv.empty:
        st.dataframe(adv.sort_values("published", ascending=False).head(100))
    else:
        st.info("Add some feed URLs in settings.toml or here to view advisories.")

st.caption("© 2025 CyTrend. MIT License. Built for portfolio demonstration.")
