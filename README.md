# Threat Pulse 📡

**Threat Pulse** is a unified IP reputation intelligence dashboard designed for SOC analysts and security researchers. It aggregates data from multiple threat intelligence feeds into a single, modern interface, allowing for quick verdict determination on suspicious IP addresses.

## ✨ Features

- **Multi-Source Intelligence**: Simultaneous queries to:
    
    - [VirusTotal](https://www.virustotal.com/ "null") (Malicious counts, ASN)
        
    - [AbuseIPDB](https://www.abuseipdb.com/ "null") (Confidence score, usage type, country, ISP)
        
    - [AlienVault OTX](https://otx.alienvault.com/ "null") (Pulse counts, latest indicators)
        
- **Smart Rate Limiting**: Built-in queuing system that respects API rate limits (specifically optimized for VirusTotal's free tier 4 req/min).
    
- **Bulk Scanning**: Support import `.txt` files containing lists of IPs (auto-cleans noise like bullets or dashes).
    
- **Local Caching**: Results are cached locally (`ip_cache.json`) for 7 days to save API credits and speed up re-scans.
    
- **Defang Support**: Automatically handles defanged IPs (e.g., `1.1.1[.]1` -> `1.1.1.1`).
    
- **CSV Export**: Export analysis results for reporting.
    
![](https://i.imgur.com/JG0UEiw.png)


## 🚀 Getting Started

### Prerequisites

- Python 3.9+
    
- API Keys for:
    
    - VirusTotal
        
    - AbuseIPDB
        
    - AlienVault OTX
        

### 1. Installation

Clone the repository:

```
git clone [https://github.com/oxygen28/threat-pulse.git](https://github.com/oxygen28/threat-pulse.git)
cd threat-pulse

```

Install dependencies (if running locally):

```
pip install -r requirements.txt

```

### 2. Configuration

Create a `.env` file in the root directory and add your API keys:

```
# .env
VIRUSTOTAL_API_KEY=your_vt_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
OTX_API_KEY=your_otx_key_here

```

### 3. Usage (Local)

Run the Flask application:

```
python app.py

```

Access the dashboard at `http://localhost:5000`.

## 🐳 Docker Support

Threat Pulse is ready for containerization.

**Using Docker Compose (Recommended):**

1. Ensure your `.env` file is configured.
    
2. Run:
    
    ```
    docker-compose up --build -d
    
    ```
    
3. Access at `http://localhost:5000`.
    

**Note:** The `ip_cache.json` file is mounted as a volume to persist scan data even if the container restarts.

## 📂 Project Structure

```
threat-pulse/
├── app.py                 # Flask entry point and routes
├── logic.py               # Core logic: API querying, caching, rate limiting
├── templates/
│   └── index.html         # Frontend dashboard
├── requirements.txt       # Python dependencies
├── Dockerfile             # Docker build instructions
├── docker-compose.yml     # Container orchestration
└── ip_cache.json          # Local cache (auto-generated)

```

## 🛡️ Note

This tool is intended for security research and defensive purposes and is meant to be run locally. Vibe coded with Gemeni.

## 📄 License

This project is licensed under the MIT License.
