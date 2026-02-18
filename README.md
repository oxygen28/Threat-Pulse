# ThreatPulse

A self-hosted threat intelligence tool for scanning IPs, domains, URLs, and file hashes against multiple providers (AbuseIPDB, VirusTotal, AlienVault OTX, and URLScan).

```
threatpulse/
├── app.py              # Flask routes and API endpoints
├── core.py             # IOC detection, provider queries, scoring, SQLite cache
├── templates/
│   └── index.html      # Single-file web UI
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── .env.example
```
---
## Features

- **Auto-detection** — paste any IP, domain, URL, or hash
- **Defang support** — accepts `1[.]1[.]1[.]1`, `hxxps://example[.]com`, etc.
- **Bulk scanning** — upload a `.txt`/`.csv` file or paste up to 500 indicators at once
- **7-day cache** — repeated lookups are served from SQLite instantly
- **History & analytics** — searchable scan log with CSV export
- **Screenshots** — urlscan.io page screenshots embedded directly in results

**Individual Scan:**
![](https://i.imgur.com/8u9SN2b.png)

Bulk **Scan:**
![](https://i.imgur.com/ITul0UF.png)

**Scan History:**
![](https://i.imgur.com/NHqGdRi.png)

---
## Quick start

### Option A — plain Python

```bash
git clone https://github.com/oxygen28/Threat-Pulse.git && cd threatpulse
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env   # add your API keys
python app.py          # → http://localhost:5000
```

### Option B — Docker

```bash
cp .env.example .env   # add your API keys
docker compose up --build   # → http://localhost:5000
```

Scan data is stored in a named Docker volume (`tp-data`) and survives container restarts.

---
## API keys

At least one key is required. Results from unconfigured providers are omitted from the score.

| Provider       | URL                                             | Free tier          |
|----------------|-------------------------------------------------|--------------------|
| VirusTotal     | https://www.virustotal.com/gui/my-apikey        | 4 req / min        |
| AbuseIPDB      | https://www.abuseipdb.com/account/api           | 1,000 req / day    |
| AlienVault OTX | https://otx.alienvault.com/api                  | 10,000 req / hour  |
| URLScan.io     | https://urlscan.io/user/apikeys                 | 100 scans / day    |

Copy `.env.example` to `.env` and fill in the keys you have.

---
## API reference

| Method | Path                | Description                                   |
| ------ | ------------------- | --------------------------------------------- |
| GET    | `/`                 | Web UI                                        |
| POST   | `/api/scan`         | Single IOC scan (JSON body, SSE)              |
| POST   | `/api/bulk`         | Bulk scan (multipart file, SSE)               |
| GET    | `/api/history`      | Search scan history                           |
| GET    | `/api/history/<id>` | Full detail for one history entry             |
| GET    | `/api/analytics`    | Aggregate stats                               |
| GET    | `/api/export/csv`   | Download history as CSV                       |
| GET    | `/api/status`       | Provider configuration status                 |
| GET    | `/api/proxy/image`  | Server-side image proxy (urlscan screenshots) |

### POST /api/scan
```json
{ "indicator": "1.1.1.1", "force": false }
```

`force: true` bypasses the 7-day cache and triggers a fresh scan.

Response is a stream of `text/event-stream` events:

```
data: {"event": "partial", "indicator": "1.1.1.1", ...}
data: {"event": "final",   "indicator": "1.1.1.1", ...}
```

### POST /api/bulk
Multipart form-data, field name `file`.  
Plain text, one indicator per line. Lines starting with `#` are ignored. Maximum 500 indicators. Duplicates are removed automatically.

### GET /api/history

| Parameter  | Type   | Description                              |
|------------|--------|------------------------------------------|
| `q`        | string | Filter by indicator (substring match)    |
| `verdict`  | string | `Malicious`, `Suspicious`, `Questionable`, or `Clean` |
| `ioc_type` | string | `ip`, `domain`, `url`, or `hash`        |
| `limit`    | int    | Results per page (default 50, max 1000)  |
| `offset`   | int    | Pagination offset                        |

---
## Scoring

Scores are a weighted sum across available providers:

| Contributor                      | Max points |
|----------------------------------|------------|
| VirusTotal malicious engine hits | +90        |
| AbuseIPDB confidence score       | +40        |
| OTX pulse count                  | +25        |
| URLScan.io verdict               | +30        |

| Score    | Verdict      |
|----------|--------------|
| 0 – 14   | Clean        |
| 15 – 39  | Questionable |
| 40 – 69  | Suspicious   |
| 70 – 100 | Malicious    |

---
## Notes

- Results are cached for **7 days** in `data/threat_pulse.db`.
- URLScan.io screenshots may take up to 70 seconds to appear while the remote scan processes.
