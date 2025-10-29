# CyTrend — Cybersecurity Trends Dashboard

A Streamlit dashboard that visualizes live(ish) cybersecurity trends from public sources. Built to showcase practical security engineering + data skills, with clean architecture and a strong README so it shines on GitHub and LinkedIn.

---

## ✨ Features

* **Vuln Trends**: Recent CVEs by week, severity distribution, top vendors/products.
* **Exploitation Signals**: Highlights entries from a Known Exploited Vulnerabilities (KEV) catalog.
* **Advisories**: Pulls security advisories from vendor RSS feeds (optional list).
* **Indicators** *(optional)*: Trending abusive IPs/domains when an API key is provided.
* **Reproducible**: Works out-of-the-box with public data; upgrades when API keys present.

> Ethical use only. For learning/research on your own data or public datasets.

---

## 🏗️ Project Structure

```
cytrend/
├─ app.py                  # Streamlit UI
├─ data_sources.py         # Fetch/parse functions per source
├─ transforms.py           # Normalization + feature engineering
├─ visuals.py              # Plotly chart builders
├─ settings.toml           # Config (API keys, feed lists)
├─ sample_data/            # Fallback JSON/CSV for offline/demo
│  ├─ cisa_kev_sample.json
│  └─ cves_sample.json
├─ requirements.txt
└─ README.md               # This file (adapt and publish)
```

---

## ⚙️ Quickstart

```bash
pip install -r requirements.txt
streamlit run app.py
```

* Add API keys in `settings.toml` (optional). Without keys, the app uses public endpoints and `sample_data/`.
* To containerize, see the Dockerfile snippet below.

---

## 🔑 Data Sources (public-first)

* **CVEs (NVD)**: Fetch recent CVEs and severities. If API limits apply, fall back to a small rolling window or `sample_data/cves_sample.json`.
* **Known Exploited Vulns (KEV)**: Parse KEV JSON (date added, vendor/product, CVE).
* **Advisories (RSS/Atom)**: Vendor feeds (e.g., Microsoft MSRC, GitHub Security, CERT). Configure in `settings.toml`.
* **Indicators (optional)**: AbuseIPDB/OTX lookups if keys provided.

> Use reasonable caching (on-disk or Streamlit cache) to avoid rate limiting and speed up the UI.

---

## 🐳 Docker Usage

Build and run the dashboard in a container:

```bash
docker build -t cytrend .
docker run -p 8501:8501 cytrend
```

Then open http://localhost:8501 in your browser.

---

## 📦 Requirements

```txt
streamlit
pandas
requests
python-dateutil
plotly
pyyaml
feedparser
```

---

## 🔧 Configuration

Edit `settings.toml` to add API keys and RSS feeds:

```toml
[api]
nvd_api_key = ""         # optional
abuseipdb_key = ""       # optional

[feeds]
# Add any RSS/Atom vendor/security feeds you care about
urls = [
  "https://example.com/security/rss",
  "https://another.example/advisories.atom"
]
```

---

## 🚦 Ethics & Safety

* Only use public data or your own environment.
* Don't scan anything you don't own/operate.
* Keep API keys secure (env vars / `.env` / GitHub secrets).

---

## 📌 Portfolio Tips

* Screenshot the dashboard's tabs and add them to the README.
* Publish a short Loom demo.
* Post a LinkedIn recap: goals, decisions, trade‑offs, and a mini‑roadmap.

---

## 🧪 Sample Data

The `sample_data/` directory contains minimal sample JSON files for offline/demo use:

* `cisa_kev_sample.json` - Sample Known Exploited Vulnerabilities
* `cves_sample.json` - Sample CVE data

These files allow the dashboard to work without API access or network connectivity.

---

## 📈 Future Enhancements

* Add enrichment (CWE mapping, EPSS scores)
* SBOM input and analysis
* Sigma rule trends
* Real-time alerting
* Enhanced caching strategies

---

## 📝 Architecture Notes

**Problem**: Tracking security trends is noisy; this dashboard normalizes public feeds for fast sense‑making.

**Solution**: Small, modular Streamlit app with clear data contracts and caching.

**Skills Shown**: API hygiene, data modeling, plotting, error handling, config management, ethical stance.

---

## MIT License

```text
MIT License

Copyright (c) 2025

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
