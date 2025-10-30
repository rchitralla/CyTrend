# CyTrend — Near-Real-Time Threat Intelligence Dashboard

A Streamlit dashboard that visualizes **near-real-time cybersecurity threat indicators** from AlienVault OTX (Open Threat Exchange). Built to showcase practical security engineering + data skills, with clean architecture and ethical use principles.

---

## ✨ Features

### Core Threat Intelligence
* **Live Threat Indicators**: Fetches latest IoCs (IPs, domains, URLs, hashes) from OTX public pulses
* **Threat Tag Analysis**: Identifies trending malware families and threat types
* **Domain Intelligence**: Extracts and analyzes domains from URL indicators
* **IP Geolocation**: Optional enrichment with country and ASN data via IPInfo
* **Auto-Refresh**: Configurable time window with automatic 60s cache expiration
* **Configurable Lookback**: Analyze threats from last 1-72 hours

### Historical Trend Analysis 📊 **NEW!**
* **📈 Automated Snapshots**: Captures daily snapshots of threat data automatically
* **Trend Indicators**: Shows ↑↓ percentage changes in metrics compared to yesterday
* **Line Charts**: Visual trends for indicator volume and pulse activity over 30 days
* **Tag Trends**: Track how specific threats (ransomware, phishing) evolve over time
* **Emerging Threats**: Automatically identifies new threat tags appearing
* **Declining Threats**: Detects threats that are no longer active
* **Campaign Detection**: Spot spikes that indicate active attack campaigns
* **Historical Context**: Understand if current activity is normal or unusual

### Interactive Features
* **🔍 Pulse Search**: Search OTX threat database by keyword (ransomware, APT28, specific campaigns)
* **🔎 Indicator Lookup**: Deep inspection of specific IPs, domains, URLs, or file hashes
  - Shows pulse count and associated threat reports
  - Optional malware analysis with AV detections
  - Lists recent pulses mentioning the indicator
* **📥 CSV Export**: Download full dataset with timestamp for SIEM integration
* **🔍 Real-time Filtering**: Search and filter indicators by IP, domain, tag, or type
* **📊 Interactive Charts**: Bar charts for indicator types, threat tags, and geolocation
* **⚙️ Customizable Views**: Adjust time windows and data volume on-the-fly
* **📅 Events Timeline**: Live feed of recent pulse activity (creates/updates with timestamps)

### User Experience
* **Non-Technical Friendly**: Plain English explanations throughout the dashboard
* **👤 User Profile**: Displays your OTX username, member since date, followers, and subscriptions
* **📚 Built-in Glossary**: Sidebar help explaining key cybersecurity concepts
* **💡 Contextual Tips**: Every chart and metric includes "what this means" captions
* **🎯 Actionable Insights**: Clear guidance on what to do with the data
* **✅ Status Indicators**: Visual confirmation of API key status and data loading
* **⏰ Human Timestamps**: Relative time displays (5m ago, 2h ago, 3d ago)

> **Ethical use only.** For learning, research, and defensive security on authorized systems.

---

## 🏗️ Project Structure

```
cytrend/
├─ app.py                  # Streamlit UI with OTX integration
├─ .env.example            # Template for API keys
├─ requirements.txt        # Python dependencies
├─ Dockerfile              # Container configuration
├─ .gitignore              # Git ignore rules
└─ README.md               # This file
```

---

## ⚙️ Quickstart

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure API Keys (Optional)

Copy `.env.example` to `.env` and add your API keys:

```bash
cp .env.example .env
```

Edit `.env`:
```env
OTX_API_KEY=your_otx_api_key_here
IPINFO_TOKEN=your_ipinfo_token_here
```

**API Keys:**
- **OTX API Key** (optional): Sign up at [otx.alienvault.com](https://otx.alienvault.com/) for higher rate limits
- **IPInfo Token** (optional): Sign up at [ipinfo.io](https://ipinfo.io/) for IP geolocation enrichment

### 3. Run the Dashboard

```bash
streamlit run app.py
```

The dashboard will open at `http://localhost:8501`

---

## 🐳 Docker Usage

Build and run in a container:

```bash
docker build -t cytrend .
docker run -p 8501:8501 --env-file .env cytrend
```

Then open `http://localhost:8501` in your browser.

---

## 🔑 Data Sources

* **AlienVault OTX**: Public threat intelligence pulses containing indicators of compromise (IoCs)
  - IPs, domains, URLs, file hashes
  - Malware tags and threat classifications
  - Community-contributed threat intelligence

* **IPInfo** (optional): IP geolocation and ASN enrichment
  - Country codes
  - Organization names
  - Autonomous System Numbers (ASN)

---

## 📦 Requirements

```
streamlit
pandas
requests
python-dateutil
python-dotenv
tldextract
```

---

## 🎯 Dashboard Features

### Key Metrics Dashboard
- **Unique Indicators**: Total count of distinct malicious items discovered
- **Indicator Types**: Number of different categories (IPs, domains, hashes, etc.)
- **Pulse Count**: Number of threat reports from the security community
- **Time Span**: Coverage period of the dataset with UTC timestamps

### Interactive Visualizations
- **Top Indicator Types**: Bar chart showing most common IoC categories
- **Threat Tags Cloud**: Top 15 malware families and attack types currently active
- **Domain Analysis**: Most frequently reported malicious domains
- **Geolocation Heatmap**: Country distribution of attack sources (when enriched)
- **Filterable Table**: Real-time search across 500+ indicators

### Sidebar Tools
- **👤 User Profile**: View your OTX account details (requires API key)
  - Username and member since date
  - Follower and subscription counts
- **📚 Glossary**: Plain-English explanations of cybersecurity terms
- **🔍 Pulse Search**: Search threat intelligence by keyword
  - Find pulses about specific malware, APT groups, or campaigns
  - Shows top 5 results with descriptions and indicator counts
  - Example searches: "ransomware", "APT28", "phishing"
- **🔎 Indicator Lookup**: Deep inspection of specific indicators
  - Supports IPv4, domains, URLs, and file hashes
  - Shows pulse count and associated threat reports
  - Optional malware analysis with AV detection results
  - Lists top 3 recent pulses mentioning the indicator
- **⚙️ Settings Guide**: Contextual help for all controls

### Events Timeline (API Key Required)
- **📅 Recent Activity Feed**: Live stream of the last 10 pulse events
- **Action Indicators**: Visual icons for different event types
  - 🆕 New pulse created
  - 📝 Pulse updated/modified
  - 🔄 Other pulse actions
- **Human-Readable Timestamps**: Shows "5m ago", "2h ago", "3d ago" format
- **Author Attribution**: See which researchers are actively contributing

### Historical Trend Analysis
- **📊 Indicator Volume Trends**: Line chart showing daily indicator counts over 30 days
- **📋 Pulse Activity Trends**: Track threat report publication rates
- **🏷️ Tag Trend Charts**: Multi-line visualization of top 8 threat tags over time
- **🔺 Emerging Threats Section**: Highlights new threat tags (e.g., new ransomware variant)
- **🔻 Declining Threats Section**: Shows threats no longer appearing (campaign ended)
- **Trend Summary**: Percentage changes, date ranges, and snapshot counts
- **Automatic Snapshots**: Saves data once per day, builds 30-day history
- **Delta Indicators**: Metrics show ↑/↓ with percentage changes
- **Demo Data Included**: 7 days of sample snapshots for immediate demonstration

### Data Management
- **CSV Export**: Download timestamped datasets for SIEM/analysis tools
- **Real-time Filter**: Search indicators by IP, domain, tag, or type
- **Auto-refresh**: Data updates every 60 seconds automatically
- **Manual Refresh**: Force immediate cache clear and reload

### Controls
- **Look-back Window**: 1-72 hours (slider)
- **Max Pages**: 1-15 pages of threat data (controls API pagination)
- **IP Enrichment**: Optional geolocation toggle (requires IPInfo token)

---

## 🚦 Ethics & Safety

* **Authorized Use Only**: Only analyze threats relevant to systems you own/operate
* **No Offensive Operations**: This tool is for defensive security and research
* **Respect Rate Limits**: Use API keys to avoid service disruption
* **Secure Credentials**: Never commit `.env` files or API keys to version control
* **Educational Purpose**: Built for portfolio demonstration and learning

---

## 📈 Technical Highlights

**Data Engineering:**
- Efficient pagination and time-based filtering
- Caching with TTL to minimize API calls
- Domain extraction from URLs using `tldextract`
- Optional IP enrichment with rate limiting

**Architecture:**
- Clean separation of data fetching and presentation
- Error handling for API failures
- Configurable time windows and data volume
- Streamlit caching for performance

**Skills Demonstrated:**
- Threat intelligence API integration
- Real-time data visualization
- Pandas data transformation
- REST API consumption
- Environment-based configuration
- Docker containerization

---

## 🔧 Configuration

### Environment Variables

The app uses `.env` file for configuration:

```env
OTX_API_KEY=        # Optional - increases rate limits
IPINFO_TOKEN=       # Optional - enables IP geolocation
```

### Customization

Edit `app.py` to customize:
- Default time window (currently 24 hours)
- Max pages to fetch (currently 6)
- Cache TTL (currently 60 seconds)
- Number of top items displayed
- Chart types and styles

---

## 🚀 Deployment Tips

### Local Development
```bash
streamlit run app.py
```

### Production Deployment
```bash
streamlit run app.py --server.port 8501 --server.address 0.0.0.0
```

### Streamlit Cloud

1. **Push to GitHub**
   ```bash
   git push origin main
   ```

2. **Deploy on Streamlit Cloud**
   - Go to [share.streamlit.io](https://share.streamlit.io)
   - Click "New app"
   - Select your GitHub repository and branch
   - Set main file path to `app.py`

3. **Add Secrets**
   - In Streamlit Cloud, click "⚙️ Settings" → "Secrets"
   - Add your API keys in TOML format:
   ```toml
   OTX_API_KEY = "your_otx_api_key_here"
   IPINFO_TOKEN = "your_ipinfo_token_here"
   ```
   - Click "Save"

4. **Verify Setup**
   - Check the sidebar for "✅ OTX API Key loaded"
   - If you see "⚠️ No OTX API Key", check your secrets configuration

---

## 📝 Portfolio Tips

* **Screenshot Examples**: Capture dashboard with various threat types
* **Demo Video**: Record a Loom showing real-time threat analysis
* **LinkedIn Post**: Highlight technical decisions and learning outcomes
* **Blog Post**: Explain OTX integration and threat intelligence concepts
* **Resume Bullet**: "Built real-time threat intelligence dashboard analyzing 1000+ IoCs/hour"

---

## 🔍 Sample Use Cases

1. **Security Research**: Analyze trending malware families and campaigns
2. **Threat Hunting**: Identify emerging indicators relevant to your environment
3. **Portfolio Project**: Demonstrate threat intelligence and data visualization skills
4. **Learning Tool**: Understand real-world threat landscape and IoC types
5. **CTI Practice**: Practice cyber threat intelligence analysis workflows

---

## 🛠️ Future Enhancements

- [ ] Export IoCs to CSV/JSON for import into SIEM
- [ ] Integration with VirusTotal for file hash enrichment
- [ ] MITRE ATT&CK framework mapping
- [ ] Historical trend analysis and time series
- [ ] Custom pulse subscriptions
- [ ] Webhook notifications for specific threat types
- [ ] Integration with STIX/TAXII feeds

---

## 📚 Resources

- [AlienVault OTX Documentation](https://otx.alienvault.com/api)
- [IPInfo API Docs](https://ipinfo.io/developers)
- [Streamlit Documentation](https://docs.streamlit.io)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)

---

## ⚖️ MIT License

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

---

**Built with ❤️ for the cybersecurity community**
