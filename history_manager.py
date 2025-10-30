"""
Historical Trend Analysis Module
Manages snapshots of indicator data and provides trend analysis
"""
import json
import os
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pandas as pd

HISTORY_DIR = Path("history")
HISTORY_DIR.mkdir(exist_ok=True)

def get_snapshot_filename(date: datetime = None) -> str:
    """Generate snapshot filename for a given date"""
    if date is None:
        date = datetime.now(timezone.utc)
    return f"snapshot_{date.strftime('%Y%m%d')}.json"

def save_snapshot(df: pd.DataFrame) -> bool:
    """
    Save current indicator data as a daily snapshot
    Returns True if saved, False if already exists for today
    """
    today_file = HISTORY_DIR / get_snapshot_filename()

    # Only save one snapshot per day
    if today_file.exists():
        return False

    # Prepare snapshot data
    snapshot = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "date": datetime.now(timezone.utc).strftime('%Y-%m-%d'),
        "total_indicators": len(df),
        "unique_indicators": df["indicator"].nunique(),
        "indicator_types": df["indicator_type"].value_counts().to_dict(),
        "top_tags": df["tags"].dropna().str.split(",").explode().str.strip().value_counts().head(20).to_dict(),
        "pulses": df["pulse_id"].nunique(),
        "indicators_sample": df.head(100).to_dict('records')  # Save sample for reference
    }

    # Save to file
    with open(today_file, 'w') as f:
        json.dump(snapshot, f, indent=2, default=str)

    return True

def load_snapshots(days_back: int = 30) -> list:
    """Load historical snapshots from the last N days"""
    snapshots = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=days_back)

    # Load all snapshot files
    for file in sorted(HISTORY_DIR.glob("snapshot_*.json")):
        try:
            with open(file, 'r') as f:
                data = json.load(f)
                # Parse date from filename
                date_str = file.stem.replace("snapshot_", "")
                snapshot_date = datetime.strptime(date_str, "%Y%m%d")

                if snapshot_date >= cutoff.replace(hour=0, minute=0, second=0, microsecond=0):
                    data['parsed_date'] = snapshot_date
                    snapshots.append(data)
        except Exception as e:
            print(f"Error loading {file}: {e}")
            continue

    return sorted(snapshots, key=lambda x: x['parsed_date'])

def calculate_trends(snapshots: list) -> dict:
    """Calculate trends from historical snapshots"""
    if len(snapshots) < 2:
        return None

    current = snapshots[-1]
    previous = snapshots[-2]

    # Calculate percentage changes
    indicator_change = ((current['total_indicators'] - previous['total_indicators']) /
                       previous['total_indicators'] * 100) if previous['total_indicators'] > 0 else 0

    pulse_change = ((current['pulses'] - previous['pulses']) /
                   previous['pulses'] * 100) if previous['pulses'] > 0 else 0

    # Find emerging tags (new or increasing)
    current_tags = set(current.get('top_tags', {}).keys())
    previous_tags = set(previous.get('top_tags', {}).keys())
    emerging_tags = list(current_tags - previous_tags)

    # Find declining tags
    declining_tags = list(previous_tags - current_tags)

    return {
        "indicator_change_pct": round(indicator_change, 1),
        "pulse_change_pct": round(pulse_change, 1),
        "emerging_tags": emerging_tags[:5],
        "declining_tags": declining_tags[:5],
        "days_tracked": len(snapshots),
        "oldest_date": snapshots[0]['date'],
        "newest_date": snapshots[-1]['date']
    }

def get_trend_timeseries(snapshots: list) -> pd.DataFrame:
    """Convert snapshots to timeseries DataFrame for charting"""
    if not snapshots:
        return pd.DataFrame()

    data = []
    for snapshot in snapshots:
        data.append({
            'date': snapshot['parsed_date'],
            'total_indicators': snapshot['total_indicators'],
            'unique_indicators': snapshot.get('unique_indicators', snapshot['total_indicators']),
            'pulses': snapshot['pulses']
        })

    df = pd.DataFrame(data)
    df['date'] = pd.to_datetime(df['date'])
    return df.sort_values('date')

def get_tag_trends(snapshots: list, top_n: int = 10) -> pd.DataFrame:
    """Get trends for top tags over time"""
    if not snapshots:
        return pd.DataFrame()

    # Collect all unique tags
    all_tags = set()
    for snapshot in snapshots:
        all_tags.update(snapshot.get('top_tags', {}).keys())

    # Build timeseries for each tag
    data = []
    for snapshot in snapshots:
        row = {'date': snapshot['parsed_date']}
        tags = snapshot.get('top_tags', {})
        for tag in all_tags:
            row[tag] = tags.get(tag, 0)
        data.append(row)

    df = pd.DataFrame(data)
    df['date'] = pd.to_datetime(df['date'])

    # Get top N tags by most recent count
    if len(snapshots) > 0:
        latest_tags = snapshots[-1].get('top_tags', {})
        top_tags = sorted(latest_tags.keys(), key=lambda x: latest_tags[x], reverse=True)[:top_n]
        columns = ['date'] + [t for t in top_tags if t in df.columns]
        df = df[columns]

    return df.sort_values('date')

def cleanup_old_snapshots(days_to_keep: int = 90):
    """Remove snapshots older than N days"""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days_to_keep)
    removed = 0

    for file in HISTORY_DIR.glob("snapshot_*.json"):
        try:
            date_str = file.stem.replace("snapshot_", "")
            snapshot_date = datetime.strptime(date_str, "%Y%m%d")

            if snapshot_date < cutoff.replace(hour=0, minute=0, second=0, microsecond=0):
                file.unlink()
                removed += 1
        except Exception:
            continue

    return removed
