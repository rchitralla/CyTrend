import plotly.express as px


def line_cves_over_time(df):
    if df.empty:
        return None
    agg = df.groupby("week").size().reset_index(name="count")
    return px.line(agg, x="week", y="count", title="Recent CVEs per week")


def bar_severity(df):
    if df.empty:
        return None
    agg = df["severity"].fillna("UNKNOWN").value_counts().reset_index()
    agg.columns = ["severity", "count"]
    return px.bar(agg, x="severity", y="count", title="Severity distribution")


def bar_top_vendors(df, n=10):
    if df.empty:
        return None
    agg = df["vendor"].dropna().value_counts().head(n).reset_index()
    agg.columns = ["vendor", "count"]
    return px.bar(agg, x="vendor", y="count", title=f"Top {n} vendors by new CVEs")
