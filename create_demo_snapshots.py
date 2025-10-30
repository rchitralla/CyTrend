"""
Create demo historical snapshots for testing trend analysis
Run once to populate the history directory with sample data
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

HISTORY_DIR = Path("history")
HISTORY_DIR.mkdir(exist_ok=True)

# Base data that will trend over time
base_tags = {
    "ransomware": 150,
    "phishing": 120,
    "malware": 100,
    "apt28": 45,
    "cobalt_strike": 30,
    "emotet": 25,
    "trojan": 80,
    "botnet": 40
}

# Create 7 days of snapshots
for days_ago in range(7, 0, -1):
    date = datetime.now(timezone.utc) - timedelta(days=days_ago)
    filename = f"snapshot_{date.strftime('%Y%m%d')}.json"
    filepath = HISTORY_DIR / filename

    # Skip if file already exists
    if filepath.exists():
        print(f"Skipping {filename} (already exists)")
        continue

    # Simulate trending data
    # Ransomware is increasing, Emotet is declining
    trend_multiplier = 1 + ((7 - days_ago) * 0.05)  # Gradual increase
    tags = {k: int(v * trend_multiplier) for k, v in base_tags.items()}

    # Emotet declining
    tags["emotet"] = max(5, int(base_tags["emotet"] * (1 - (7 - days_ago) * 0.1)))

    # Add new threat on day 3
    if days_ago <= 3:
        tags["lockbit"] = 20 + ((3 - days_ago) * 10)

    # Calculate totals
    total_indicators = 5000 + (days_ago * 100) + ((7 - days_ago) * 200)
    unique_indicators = int(total_indicators * 0.7)
    pulses = 150 + ((7 - days_ago) * 5)

    snapshot = {
        "timestamp": date.isoformat(),
        "date": date.strftime('%Y-%m-%d'),
        "total_indicators": total_indicators,
        "unique_indicators": unique_indicators,
        "indicator_types": {
            "ipv4": int(total_indicators * 0.4),
            "domain": int(total_indicators * 0.25),
            "url": int(total_indicators * 0.20),
            "filehash-sha256": int(total_indicators * 0.15)
        },
        "top_tags": tags,
        "pulses": pulses,
        "indicators_sample": []
    }

    with open(filepath, 'w') as f:
        json.dump(snapshot, f, indent=2)

    print(f"Created {filename}")

print("\n✅ Demo snapshots created successfully!")
print("Run your dashboard to see historical trend analysis.")
