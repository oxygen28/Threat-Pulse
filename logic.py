import json
import threading
import requests
import ipaddress
import re
import time
import logging
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from tempfile import NamedTemporaryFile
import os

# ===================== CONFIGURATION =====================
CACHE_FILE = Path("ip_cache.json")
CACHE_TTL = 7 * 24 * 60 * 60  # 7 Days
CACHE_LOCK = threading.Lock()
IP_CACHE = {}

# Configure Logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# ===================== CATEGORY MAP =====================
ABUSE_CATEGORY_MAP = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack",
    5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP",
    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
    13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
    17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host",
    21: "Web App Attack", 22: "SSH Abuse", 23: "IoT Targeted"
}

# ===================== UTILS =====================

def refang_ip(input_str):
    if not input_str:
        return ""
    clean = input_str.replace("-", " ").replace("~", " ").replace("*", " ").replace("•", " ")
    clean = clean.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    clean = clean.replace("hxxp", "http").replace("[", "").replace("]", "")
    match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', clean)
    return match.group(1) if match else clean.strip()

def validate_ip(ip_input):
    cleaned = refang_ip(ip_input)
    try:
        obj = ipaddress.ip_address(cleaned)
        if obj.is_private or obj.is_loopback:
             pass 
        return str(obj), True
    except ValueError:
        return ip_input, False

# ===================== CACHE MANAGER =====================

def load_cache():
    if CACHE_FILE.exists():
        try:
            with open(CACHE_FILE, 'r') as f:
                IP_CACHE.update(json.load(f))
        except (json.JSONDecodeError, IOError) as e:
            logging.error(f"Cache load failed: {e}")

def save_cache_atomic():
    try:
        directory = CACHE_FILE.parent
        with NamedTemporaryFile('w', dir=directory, delete=False) as tf:
            json.dump(IP_CACHE, tf, indent=2)
            tempname = tf.name
        
        try:
            os.replace(tempname, CACHE_FILE)
        except OSError as e:
            if e.errno in (16, 18):
                shutil.copyfile(tempname, CACHE_FILE)
                os.remove(tempname)
            else:
                raise e
    except Exception as e:
        logging.error(f"Cache save failed: {e}")
        if 'tempname' in locals() and os.path.exists(tempname):
            try: os.remove(tempname)
            except OSError: pass

load_cache()

# ===================== API CLIENTS =====================

class RateLimiter:
    def __init__(self, calls_per_minute):
        self.interval = 60.0 / calls_per_minute
        self.last_check = 0
        self.lock = threading.Lock()

    def wait_and_allow(self):
        with self.lock:
            now = time.time()
            time_since_last = now - self.last_check
            if time_since_last < self.interval:
                time.sleep(self.interval - time_since_last)
            self.last_check = time.time()
            return True

limiters = {
    "vt": RateLimiter(4),
    "otx": RateLimiter(600),
    "abuse": RateLimiter(3000)
}

def query_virustotal(ip, key):
    if not key: return None
    limiters["vt"].wait_and_allow()
    
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=20 
        )
        if r.status_code == 200:
            data = r.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "reputation": data.get("reputation", 0),
                "asn": data.get("asn"),
                "as_owner": data.get("as_owner"),
                "link": f"https://www.virustotal.com/gui/ip-address/{ip}"
            }
    except Exception as e:
        logging.error(f"VT Error: {e}")
    return None

def query_abuseipdb(ip, key):
    if not key: return None
    limiters["abuse"].wait_and_allow()

    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=20
        )
        if r.status_code == 200:
            d = r.json().get("data", {})
            
            reports = d.get("reports", [])
            recent_categories = []
            seen_cats = set()
            for report in reports:
                for cat_id in report.get("categories", []):
                    if cat_id in ABUSE_CATEGORY_MAP and cat_id not in seen_cats:
                        recent_categories.append(ABUSE_CATEGORY_MAP[cat_id])
                        seen_cats.add(cat_id)
                if len(recent_categories) >= 3: break

            return {
                "score": d.get("abuseConfidenceScore", 0),
                "reports": d.get("totalReports", 0),
                "isp": d.get("isp"),
                "country": d.get("countryCode"),
                "country_name": d.get("countryName"),
                "usage_type": d.get("usageType"),
                "domain": d.get("domain"),
                "categories": recent_categories,
                "last_reported": d.get("lastReportedAt")
            }
    except Exception as e:
        logging.error(f"AbuseIPDB Error: {e}")
    return None

def query_otx(ip, key):
    if not key: return None
    limiters["otx"].wait_and_allow()

    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=20
        )
        if r.status_code == 200:
            data = r.json()
            pulse_info = data.get("pulse_info", {})
            pulses = pulse_info.get("pulses", [])
            return {
                "count": pulse_info.get("count", 0),
                "latest_pulse": pulses[0]["name"] if pulses else None
            }
    except Exception as e:
        logging.error(f"OTX Error: {e}")
    return None

# ===================== AGGREGATION LOGIC =====================

def calculate_verdict(results):
    score = 0
    verdict = "Clean"
    color = "green"
    
    vt = results.get("virustotal")
    if vt:
        if vt["malicious"] > 0:
            score += 50 + (vt["malicious"] * 10)
        elif vt["suspicious"] > 0:
            score += 20

    ab = results.get("abuseipdb")
    if ab:
        score += ab["score"] * 0.5 

    otx = results.get("otx")
    if otx and otx["count"] > 0:
        score += 10 + (otx["count"] * 2)

    final_score = min(round(score), 100)

    if final_score >= 60:
        verdict = "Malicious"
        color = "red"
    elif final_score >= 20:
        verdict = "Suspicious"
        color = "orange"

    return verdict, final_score, color

def scan_ip(ip, keys, skip_vt=False, skip_otx=False):
    now = time.time()
    
    # 1. Quick Cache Check
    prev_data = None
    with CACHE_LOCK:
        cached = IP_CACHE.get(ip)
        if cached and (now - cached["timestamp"] < CACHE_TTL):
            prev_data = cached["data"]
            providers = prev_data.get("providers", {})
            
            # Check if we have the data we are allowed to ask for
            # If key is missing, we treat it as "satisfied" because we can't fetch it anyway
            has_vt = providers.get("virustotal") is not None
            has_otx = providers.get("otx") is not None
            
            satisfied_vt = skip_vt or has_vt
            satisfied_otx = skip_otx or has_otx
            
            if satisfied_vt and satisfied_otx:
                return prev_data

    # 2. Determine Missing Data
    prev_providers = prev_data.get("providers", {}) if prev_data else {}
    results = {
        "virustotal": prev_providers.get("virustotal"),
        "abuseipdb": prev_providers.get("abuseipdb"),
        "otx": prev_providers.get("otx")
    }

    # 3. Parallel Fetch
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {}
        
        # Only submit if missing, not skipped, AND KEY EXISTS
        if not skip_vt and not results["virustotal"] and keys.get("vt"):
             futures[executor.submit(query_virustotal, ip, keys['vt'])] = 'virustotal'
        
        if not results["abuseipdb"] and keys.get("abuse"):
             futures[executor.submit(query_abuseipdb, ip, keys['abuse'])] = 'abuseipdb'
             
        if not skip_otx and not results["otx"] and keys.get("otx"):
             futures[executor.submit(query_otx, ip, keys['otx'])] = 'otx'
             
        for future in as_completed(futures):
            provider = futures[future]
            try:
                res = future.result()
                if res is not None:
                    results[provider] = res
            except Exception as e:
                logging.error(f"Provider {provider} failed: {e}")

    # 4. Analysis
    verdict, score, color = calculate_verdict(results)
    vt_res = results.get("virustotal") or {}
    ab_res = results.get("abuseipdb") or {}
    
    def get_meta(key, default):
        new_val = ab_res.get(key)
        if new_val: return new_val
        if prev_data and isinstance(prev_data.get("meta"), dict):
            return prev_data["meta"].get(key, default)
        return default

    prev_asn = "N/A"
    if prev_data and isinstance(prev_data.get("meta"), dict):
        prev_asn = prev_data["meta"].get("asn", "N/A")
    asn_val = vt_res.get("asn") or prev_asn

    meta = {
        "country": get_meta("country", "Unknown"),
        "country_name": get_meta("country_name", ""),
        "usage_type": get_meta("usage_type", ""),
        "isp": get_meta("isp", "Unknown"),
        "domain": get_meta("domain", "N/A"),
        "asn": asn_val,
        "as_owner": vt_res.get("as_owner") or (prev_data["meta"].get("as_owner", "") if prev_data and "meta" in prev_data else "")
    }

    # 5. Atomic Merge & Save
    final_output = None
    with CACHE_LOCK:
        current_entry = IP_CACHE.get(ip)
        current_providers = {}
        
        if current_entry and (now - current_entry["timestamp"] < CACHE_TTL):
            current_providers = current_entry["data"].get("providers", {})
        
        final_providers = current_providers.copy()
        for k, v in results.items():
            if v is not None:
                final_providers[k] = v

        final_output = {
            "ip": ip,
            "timestamp": now,
            "verdict": verdict,
            "score": score,
            "color": color,
            "meta": meta,
            "providers": final_providers
        }
        
        IP_CACHE[ip] = {"timestamp": now, "data": final_output}
        save_cache_atomic()

    return final_output
