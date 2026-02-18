"""
ThreatPulse · core.py

Handles IOC detection, provider queries, scoring, caching, and history.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import re
import socket
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

log = logging.getLogger("threat_pulse")

VERSION   = "2.0.0"
DB_FILE   = Path("data/threat_pulse.db")
CACHE_TTL = timedelta(hours=168)  # 7 days

ABUSE_CATEGORIES: dict[int, str] = {
    1:  "DNS Compromise",
    2:  "DNS Poisoning",
    3:  "Fraud Orders",
    4:  "DDoS Attack",
    5:  "FTP Brute-Force",
    6:  "Ping of Death",
    7:  "Phishing",
    8:  "Fraud VoIP",
    9:  "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH Abuse",
    23: "IoT Targeted",
}


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

_db_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    with _db_lock, _connect() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS cache (
                indicator   TEXT NOT NULL,
                ioc_type    TEXT NOT NULL,
                result_json TEXT NOT NULL,
                cached_at   TEXT NOT NULL,
                PRIMARY KEY (indicator, ioc_type)
            );
            CREATE TABLE IF NOT EXISTS history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator   TEXT    NOT NULL,
                ioc_type    TEXT    NOT NULL,
                verdict     TEXT    NOT NULL,
                score       INTEGER NOT NULL,
                country     TEXT,
                isp         TEXT,
                result_json TEXT,
                scanned_at  TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_hist_time    ON history(scanned_at DESC);
            CREATE INDEX IF NOT EXISTS idx_hist_verdict ON history(verdict);
            CREATE INDEX IF NOT EXISTS idx_hist_type    ON history(ioc_type);
        """)
        # Migration: add result_json column for upgrades from older schema versions
        try:
            c.execute("ALTER TABLE history ADD COLUMN result_json TEXT")
            c.commit()
        except Exception:
            pass
    log.info("DB ready → %s", DB_FILE)


@contextmanager
def _db():
    with _db_lock:
        conn = _connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

def cache_get(indicator: str, ioc_type: str) -> Optional[dict]:
    with _db() as c:
        row = c.execute(
            "SELECT result_json, cached_at FROM cache WHERE indicator=? AND ioc_type=?",
            (indicator.lower(), ioc_type),
        ).fetchone()
    if not row:
        return None
    age = datetime.now(timezone.utc) - datetime.fromisoformat(row["cached_at"]).replace(tzinfo=timezone.utc)
    return json.loads(row["result_json"]) if age < CACHE_TTL else None


def cache_set(indicator: str, ioc_type: str, result: dict) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as c:
        c.execute(
            """INSERT INTO cache (indicator, ioc_type, result_json, cached_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(indicator, ioc_type)
               DO UPDATE SET result_json=excluded.result_json, cached_at=excluded.cached_at""",
            (indicator.lower(), ioc_type, json.dumps(result), now),
        )


def history_add(r: dict) -> None:
    m = r.get("meta", {})
    with _db() as c:
        c.execute(
            "INSERT INTO history(indicator, ioc_type, verdict, score, country, isp, result_json, scanned_at)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            (
                r["indicator"], r["type"], r["verdict"], r["score"],
                m.get("country"), m.get("isp"),
                json.dumps(r),
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def history_search(
    q: str = "",
    verdict: str = "",
    ioc_type: str = "",
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    sql = (
        "SELECT id, indicator, ioc_type, verdict, score, country, isp, scanned_at, result_json"
        " FROM history WHERE 1=1"
    )
    args: list = []
    if q:
        sql += " AND indicator LIKE ?"
        args.append(f"%{q}%")
    if verdict:
        sql += " AND verdict=?"
        args.append(verdict)
    if ioc_type:
        sql += " AND ioc_type=?"
        args.append(ioc_type)
    sql += " ORDER BY scanned_at DESC LIMIT ? OFFSET ?"
    args += [limit, offset]

    with _db() as c:
        rows = c.execute(sql, args).fetchall()

    result = []
    for row in rows:
        d = dict(row)
        if d.get("result_json"):
            try:
                d["full"] = json.loads(d["result_json"])
            except Exception:
                d["full"] = {}
        else:
            d["full"] = {}
        result.append(d)
    return result


def get_analytics(ioc_type: str = "") -> dict:
    type_filter = " AND ioc_type=?" if ioc_type else ""
    type_args   = [ioc_type] if ioc_type else []

    with _db() as c:
        total  = c.execute(f"SELECT COUNT(*) FROM history WHERE 1=1{type_filter}", type_args).fetchone()[0]
        mal    = c.execute(f"SELECT COUNT(*) FROM history WHERE verdict='Malicious'{type_filter}", type_args).fetchone()[0]
        sus    = c.execute(f"SELECT COUNT(*) FROM history WHERE verdict='Suspicious'{type_filter}", type_args).fetchone()[0]
        recent = c.execute(
            f"SELECT indicator, ioc_type, verdict, score, country, scanned_at"
            f" FROM history WHERE 1=1{type_filter} ORDER BY scanned_at DESC LIMIT 10",
            type_args,
        ).fetchall()
        top_cc = c.execute(
            f"SELECT country, COUNT(*) c FROM history"
            f" WHERE verdict='Malicious' AND country IS NOT NULL{type_filter}"
            f" GROUP BY country ORDER BY c DESC LIMIT 8",
            type_args,
        ).fetchall()
        by_type = c.execute(
            "SELECT ioc_type, COUNT(*) c FROM history GROUP BY ioc_type ORDER BY c DESC"
        ).fetchall()

    return {
        "total":        total,
        "malicious":    mal,
        "suspicious":   sus,
        "clean":        total - mal - sus,
        "recent":       [dict(r) for r in recent],
        "top_countries":[dict(r) for r in top_cc],
        "by_type":      [dict(r) for r in by_type],
    }


# ---------------------------------------------------------------------------
# Rate limiters
# ---------------------------------------------------------------------------

class _RateLimiter:
    """Simple token-bucket rate limiter (per-minute granularity)."""

    def __init__(self, per_minute: int):
        self._interval = 60.0 / max(per_minute, 1)
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self):
        with self._lock:
            gap = time.monotonic() - self._last
            if gap < self._interval:
                time.sleep(self._interval - gap)
            self._last = time.monotonic()


_rl_vt    = _RateLimiter(4)      # VirusTotal free: 4 req/min
_rl_abuse = _RateLimiter(3000)   # AbuseIPDB free: 1,000 req/day → ~0.7/min, using 3000 to be safe
_rl_otx   = _RateLimiter(600)    # OTX: 10,000 req/hr
_rl_urlsc = _RateLimiter(60)     # URLScan free: 60 submissions/min


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

_http = requests.Session()
_http.headers["User-Agent"] = f"ThreatPulse/{VERSION}"


def _get(url: str, *, headers=None, params=None, timeout=20) -> Optional[dict]:
    try:
        r = _http.get(url, headers=headers, params=params, timeout=timeout)
        if r.status_code in (404, 204):
            return None
        if r.status_code == 429:
            log.warning("Rate-limited: %s", url)
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        log.warning("HTTP error %s: %s", url, e)
        return None


def _post_json(url: str, *, headers=None, json_body=None, timeout=20) -> Optional[dict]:
    try:
        r = _http.post(url, headers=headers, json=json_body, timeout=timeout)
        if r.status_code in (404, 204):
            return None
        if r.status_code == 429:
            log.warning("Rate-limited POST: %s", url)
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        log.warning("HTTP POST error %s: %s", url, e)
        return None


def _post_form(url: str, *, headers=None, data=None, timeout=20) -> Optional[dict]:
    try:
        r = _http.post(url, headers=headers, data=data, timeout=timeout)
        if r.status_code in (404, 204):
            return None
        if r.status_code == 429:
            log.warning("Rate-limited POST: %s", url)
            return None
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        log.warning("HTTP POST error %s: %s", url, e)
        return None


# ---------------------------------------------------------------------------
# IOC detection
# ---------------------------------------------------------------------------

def _refang(s: str) -> str:
    """Normalise defanged indicators back to their original form."""
    # Named dot-defanging (order-independent)
    for find, rep in [
        ("[.]", "."), ("{.}", "."), ("(.)", "."),
        ("[dot]", "."), ("(dot)", "."), ("{dot}", "."),
    ]:
        s = s.replace(find, rep)

    # Strip lone bracket characters (not part of dot-defanging)
    s = re.sub(r'\[(?!\.)(?!\])', '', s)
    s = re.sub(r'(?<!\[)\]', '', s)
    s = re.sub(r'\{(?!\.)(?!\})', '', s)
    s = re.sub(r'(?<!\{)\}', '', s)

    # Scheme replacement (brackets already stripped above)
    for find, rep in [
        ("hxxp://", "http://"), ("hxxps://", "https://"),
        ("hXXp://", "http://"), ("hXXps://", "https://"),
    ]:
        s = s.replace(find, rep)

    return s.strip()


def detect_ioc(raw: str) -> dict:
    """
    Classify a raw string as ip, domain, url, or hash.
    Returns a dict with keys: indicator, type, valid, error, [hash_type].
    """
    s = _refang(raw)

    # IP address
    try:
        ip = ipaddress.ip_address(s)
        if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return {"indicator": str(ip), "type": "ip", "valid": False,
                    "error": f"Non-routable address: {ip}"}
        return {"indicator": str(ip), "type": "ip", "valid": True, "error": None}
    except ValueError:
        pass

    # Hash (strip optional prefix like "sha256:abc...")
    stripped = re.sub(r"^(md5|sha1|sha256)[:\s]+", "", s, flags=re.I)
    if re.fullmatch(r"[0-9a-fA-F]{32}", stripped):
        return {"indicator": stripped.lower(), "type": "hash", "valid": True, "error": None, "hash_type": "md5"}
    if re.fullmatch(r"[0-9a-fA-F]{40}", stripped):
        return {"indicator": stripped.lower(), "type": "hash", "valid": True, "error": None, "hash_type": "sha1"}
    if re.fullmatch(r"[0-9a-fA-F]{64}", stripped):
        return {"indicator": stripped.lower(), "type": "hash", "valid": True, "error": None, "hash_type": "sha256"}

    # URL vs domain
    # Rule: bare domain → domain scan; explicit trailing slash → URL scan
    if re.match(r"https?://", s, re.I) or ("/" in s and "." in s):
        original_input = s
        if not re.match(r"https?://", s, re.I):
            s = "http://" + s
        parsed = urlparse(s)
        if parsed.netloc:
            user_added_slash = original_input.rstrip("/") != original_input
            has_real_path    = parsed.path and parsed.path not in ("", "/")
            has_query        = bool(parsed.query)
            has_fragment     = bool(parsed.fragment)
            if user_added_slash and parsed.path == "/" and not has_query and not has_fragment:
                return {"indicator": s, "type": "url", "valid": True, "error": None}
            if not has_real_path and not has_query and not has_fragment:
                return {"indicator": parsed.netloc.lower(), "type": "domain", "valid": True, "error": None}
            return {"indicator": s, "type": "url", "valid": True, "error": None}

    # Domain
    domain_re = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    if re.match(domain_re, s):
        return {"indicator": s.lower(), "type": "domain", "valid": True, "error": None}

    return {"indicator": s, "type": "unknown", "valid": False, "error": "Cannot identify indicator type"}


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def _vt_query(indicator: str, ioc_type: str, key: str) -> Optional[dict]:
    _rl_vt.wait()
    base    = "https://www.virustotal.com/api/v3"
    headers = {"x-apikey": key}

    if ioc_type == "url":
        return _vt_scan_url(indicator, base, headers)

    path_map = {
        "ip":     f"ip_addresses/{indicator}",
        "domain": f"domains/{indicator}",
        "hash":   f"files/{indicator}",
    }
    path = path_map.get(ioc_type)
    if not path:
        return None

    data = _get(f"{base}/{path}", headers=headers)
    if not data:
        return None

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    gui   = {"ip": "ip-address", "domain": "domain", "hash": "file"}.get(ioc_type, ioc_type)

    out: dict = {
        "malicious":  stats.get("malicious",  0),
        "suspicious": stats.get("suspicious", 0),
        "harmless":   stats.get("harmless",   0),
        "undetected": stats.get("undetected", 0),
        "total":      sum(stats.values()),
        "link":       f"https://www.virustotal.com/gui/{gui}/{indicator}",
    }

    if ioc_type == "ip":
        out.update(
            asn=attrs.get("asn"),
            as_owner=attrs.get("as_owner"),
            country=attrs.get("country"),
            network=attrs.get("network"),
            tags=attrs.get("tags", []),
        )
    elif ioc_type == "domain":
        out.update(
            registrar=attrs.get("registrar"),
            creation_date=attrs.get("creation_date"),
            categories=attrs.get("categories", {}),
            tags=attrs.get("tags", []),
            reputation=attrs.get("reputation", 0),
            dns_records=attrs.get("last_dns_records", [])[:6],
        )
    elif ioc_type == "hash":
        out.update(
            md5=attrs.get("md5"),
            sha1=attrs.get("sha1"),
            sha256=attrs.get("sha256"),
            file_type=attrs.get("type_description"),
            file_size=attrs.get("size"),
            file_names=attrs.get("names", [])[:5],
            threat_label=(attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
            magic=attrs.get("magic", ""),
            tags=attrs.get("tags", []),
            sandbox_verdicts=list((attrs.get("sandbox_verdicts") or {}).values())[:3],
        )

    return out


def _vt_scan_url(indicator: str, base: str, headers: dict) -> Optional[dict]:
    """Submit a URL to VT, poll for analysis result, return normalised data."""
    submit = _post_form(f"{base}/urls", headers=headers, data={"url": indicator})
    if submit:
        analysis_id = (submit.get("data", {}).get("id") or "")
        if analysis_id:
            for _ in range(4):
                _rl_vt.wait()
                analysis = _get(f"{base}/analyses/{analysis_id}", headers=headers)
                if analysis:
                    attrs  = analysis.get("data", {}).get("attributes", {})
                    status = attrs.get("status", "")
                    if status == "completed":
                        stats = attrs.get("stats", {})
                        uid   = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
                        _rl_vt.wait()
                        url_data  = _get(f"{base}/urls/{uid}", headers=headers)
                        url_attrs = (url_data or {}).get("data", {}).get("attributes", {})
                        return {
                            "malicious":    stats.get("malicious",  0),
                            "suspicious":   stats.get("suspicious", 0),
                            "harmless":     stats.get("harmless",   0),
                            "undetected":   stats.get("undetected", 0),
                            "total":        sum(stats.values()),
                            "link":         f"https://www.virustotal.com/gui/url/{uid}",
                            "final_url":    url_attrs.get("last_final_url", ""),
                            "title":        url_attrs.get("title", ""),
                            "categories":   url_attrs.get("categories", {}),
                            "threat_names": url_attrs.get("threat_names", []),
                        }
                time.sleep(5)

    # Fallback: check if VT already has a cached result for this URL
    log.warning("[vt] URL scan timed out for %s — used ~5 quota calls", indicator)
    uid      = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
    _rl_vt.wait()
    url_data = _get(f"{base}/urls/{uid}", headers=headers)
    if url_data:
        url_attrs = url_data.get("data", {}).get("attributes", {})
        stats     = url_attrs.get("last_analysis_stats", {})
        if stats:
            return {
                "malicious":    stats.get("malicious",  0),
                "suspicious":   stats.get("suspicious", 0),
                "harmless":     stats.get("harmless",   0),
                "undetected":   stats.get("undetected", 0),
                "total":        sum(stats.values()),
                "link":         f"https://www.virustotal.com/gui/url/{uid}",
                "final_url":    url_attrs.get("last_final_url", ""),
                "title":        url_attrs.get("title", ""),
                "categories":   url_attrs.get("categories", {}),
                "threat_names": url_attrs.get("threat_names", []),
            }

    return None


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

def _abuse_query(ip: str, key: str) -> Optional[dict]:
    _rl_abuse.wait()
    data = _get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
    )
    if not data:
        return None

    d = data.get("data", {})

    # Collect unique abuse categories from the most recent reports
    cats: list[str] = []
    seen: set[int]  = set()
    for report in d.get("reports", []):
        for cid in report.get("categories", []):
            if cid not in seen and cid in ABUSE_CATEGORIES:
                cats.append(ABUSE_CATEGORIES[cid])
                seen.add(cid)
        if len(cats) >= 6:
            break

    return {
        "score":          d.get("abuseConfidenceScore", 0),
        "reports":        d.get("totalReports", 0),
        "distinct_users": d.get("numDistinctUsers", 0),
        "isp":            d.get("isp"),
        "usage_type":     d.get("usageType"),
        "domain":         d.get("domain"),
        "country":        d.get("countryCode"),
        "country_name":   d.get("countryName"),
        "is_whitelisted": d.get("isWhitelisted", False),
        "last_reported":  d.get("lastReportedAt"),
        "categories":     cats,
    }


# ---------------------------------------------------------------------------
# AlienVault OTX
# ---------------------------------------------------------------------------

def _otx_query(indicator: str, ioc_type: str, key: str) -> Optional[dict]:
    _rl_otx.wait()
    type_map = {
        "ip":     f"IPv4/{indicator}/general",
        "domain": f"domain/{indicator}/general",
        "url":    f"url/{indicator}/general",
        "hash":   f"file/{indicator}/general",
    }
    path = type_map.get(ioc_type)
    if not path:
        return None

    data = _get(
        f"https://otx.alienvault.com/api/v1/indicators/{path}",
        headers={"X-OTX-API-KEY": key},
    )
    if not data:
        return None

    pulse_info = data.get("pulse_info", {})
    pulses     = pulse_info.get("pulses", [])

    tags:     set[str] = set()
    families: set[str] = set()
    actors:   set[str] = set()
    for p in pulses:
        tags.update(p.get("tags", []))
        for f in p.get("malware_families", []):
            name = f.get("display_name") if isinstance(f, dict) else f
            if name:
                families.add(name)
        if p.get("adversary"):
            actors.add(p["adversary"])

    geo    = data.get("geo", {})
    result = {
        "count":            pulse_info.get("count", 0),
        "pulses":           [
            {
                "name":    p.get("name"),
                "author":  p.get("author_name"),
                "tlp":     p.get("TLP"),
                "created": p.get("created"),
            }
            for p in pulses[:5]
        ],
        "tags":             list(tags)[:8],
        "malware_families": list(families),
        "threat_actors":    list(actors),
    }

    if ioc_type == "ip":
        result.update(country_name=geo.get("country_name", ""), city=geo.get("city", ""), asn=geo.get("asn", ""))
    elif ioc_type == "domain":
        result.update(alexa=data.get("alexa", ""))
    elif ioc_type == "url":
        result.update(domain=data.get("domain", ""), hostname=data.get("hostname", ""))
    elif ioc_type == "hash":
        result.update(file_type=data.get("type", ""), file_class=data.get("type_title", ""))

    return result


# ---------------------------------------------------------------------------
# URLScan.io
# ---------------------------------------------------------------------------

def _urlscan_query(indicator: str, ioc_type: str, key: str) -> Optional[dict]:
    """
    Submit a URL or domain scan to urlscan.io, poll for result,
    and return structured data including the screenshot URL.
    """
    _rl_urlsc.wait()
    headers = {"API-Key": key, "Content-Type": "application/json"}
    target  = indicator if ioc_type == "url" else f"https://{indicator}"

    # Check for a recent existing scan to avoid unnecessary quota usage
    search_q = f"page.url:{indicator}" if ioc_type == "url" else f"page.domain:{indicator}"
    try:
        sr = _get(
            "https://urlscan.io/api/v1/search/",
            headers={"API-Key": key},
            params={"q": search_q, "size": 1},
            timeout=15,
        )
        if sr and sr.get("results"):
            hit  = sr["results"][0]
            uuid = hit.get("task", {}).get("uuid", "")
            ts   = hit.get("task", {}).get("time", "")
            if uuid and ts:
                try:
                    age = datetime.now(timezone.utc) - datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if age.total_seconds() < 86400:  # reuse scans less than 24 hours old
                        return _urlscan_fetch_result(uuid, key)
                except Exception:
                    pass
    except Exception:
        pass

    # Submit a new scan
    try:
        sub = _post_json(
            "https://urlscan.io/api/v1/scan/",
            headers=headers,
            json_body={"url": target, "visibility": "unlisted"},
            timeout=15,
        )
    except Exception as e:
        log.warning("urlscan submit error: %s", e)
        return {"error": "submit_failed", "message": str(e)}

    if not sub:
        return {"error": "submit_failed", "message": "No response from urlscan.io"}

    if "message" in sub and "uuid" not in sub:
        msg = sub.get("message", "Unknown error")
        if "prevented" in msg.lower() or "blocked" in msg.lower():
            return {"error": "cannot_scan", "message": msg}
        return {"error": "submit_failed", "message": msg}

    uuid = sub.get("uuid")
    if not uuid:
        return {"error": "no_uuid", "message": "urlscan.io did not return a scan UUID"}

    return _urlscan_poll(uuid, key, max_attempts=10, interval=7)


def _urlscan_poll(uuid: str, key: str, max_attempts: int = 10, interval: int = 7) -> dict:
    """Poll urlscan.io until the result is available or we time out."""
    for attempt in range(max_attempts):
        if attempt > 0:
            time.sleep(interval)
        result = _urlscan_fetch_result(uuid, key)
        if result is not None:
            return result

    # Timed out — return a pending state so the frontend can display the link
    return {
        "error":          "pending",
        "message":        "Scan still processing — check back later",
        "uuid":           uuid,
        "result_url":     f"https://urlscan.io/result/{uuid}/",
        "screenshot_url": f"https://urlscan.io/screenshots/{uuid}.png",
    }


def _urlscan_fetch_result(uuid: str, key: str) -> Optional[dict]:
    """Fetch a completed urlscan result. Returns None if the result is not ready yet."""
    res = _get(f"https://urlscan.io/api/v1/result/{uuid}/", headers={"API-Key": key}, timeout=15)
    if not res:
        return None

    page         = res.get("page", {})
    verdicts_raw = res.get("verdicts", {})
    overall      = verdicts_raw.get("overall", {})
    urlscan_v    = verdicts_raw.get("urlscan", {})

    # Extract TLS issuer from the first request in the waterfall
    tls_issuer = ""
    requests_data = res.get("data", {}).get("requests", [])
    if requests_data:
        tls_issuer = (
            requests_data[0]
            .get("response", {})
            .get("response", {})
            .get("securityDetails", {})
            .get("issuer", "")
        )

    return {
        "uuid":           uuid,
        "result_url":     f"https://urlscan.io/result/{uuid}/",
        "screenshot_url": f"https://urlscan.io/screenshots/{uuid}.png",
        "score":          overall.get("score", 0),
        "malicious":      overall.get("malicious", False),
        "categories":     overall.get("categories", [])[:6],
        "brands":         overall.get("brands", [])[:4],
        "tags":           overall.get("tags", [])[:6],
        "verdict_label":  urlscan_v.get("score", 0),
        "country":        page.get("country", ""),
        "server":         page.get("server", ""),
        "ip":             page.get("ip", ""),
        "asnname":        page.get("asnname", ""),
        "asn":            page.get("asn", ""),
        "url":            page.get("url", ""),
        "title":          page.get("title", ""),
        "mime_type":      page.get("mimeType", ""),
        "status_code":    page.get("status", ""),
        "redirect_url":   page.get("redirected", ""),
        "domain":         page.get("domain", ""),
        "ptr":            page.get("ptr", ""),
        "tls_issuer":     tls_issuer,
    }


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(providers: dict) -> tuple[str, int, str]:
    """
    Compute a 0–100 risk score from available provider results.
    Returns (verdict, score, colour).
    """
    score = 0.0

    vt = providers.get("virustotal") or {}
    if vt.get("malicious", 0) > 0:
        score += 50 + min(vt["malicious"] * 5, 40)
    elif vt.get("suspicious", 0) > 0:
        score += 25

    ab = providers.get("abuseipdb") or {}
    score += ab.get("score", 0) * 0.40

    otx = providers.get("otx") or {}
    cnt = otx.get("count", 0)
    if cnt > 0:
        score += min(10 + cnt * 2, 25)

    us = providers.get("urlscan") or {}
    if us.get("malicious"):
        score += 30
    elif us.get("score", 0) >= 50:
        score += 15

    final = min(round(score), 100)

    if final >= 70:
        return "Malicious",    final, "red"
    if final >= 40:
        return "Suspicious",   final, "orange"
    if final >= 15:
        return "Questionable", final, "yellow"
    return "Clean", final, "green"


# ---------------------------------------------------------------------------
# Scan (streaming)
# ---------------------------------------------------------------------------

def scan_stream(raw: str, keys: dict, force: bool = False):
    """
    Generator that yields partial result dicts as each provider completes.
    Each yielded dict has event="partial" or event="final".
    """
    ioc = detect_ioc(raw)
    if not ioc["valid"]:
        yield {"event": "error", "error": ioc["error"], "indicator": raw}
        return

    ind  = ioc["indicator"]
    kind = ioc["type"]

    if not force:
        hit = cache_get(ind, kind)
        if hit:
            log.info("cache hit  %s", ind)
            hit["event"]  = "final"
            hit["cached"] = True
            yield hit
            return

    log.info("[%s] scanning %s", kind, ind)

    results: dict = {}
    queried: list = []
    futures: dict = {}

    executor = ThreadPoolExecutor(max_workers=5)
    try:
        if keys.get("vt"):
            futures[executor.submit(_vt_query, ind, kind, keys["vt"])] = "virustotal"
            queried.append("virustotal")
        if keys.get("abuse") and kind == "ip":
            futures[executor.submit(_abuse_query, ind, keys["abuse"])] = "abuseipdb"
            queried.append("abuseipdb")
        if keys.get("otx"):
            futures[executor.submit(_otx_query, ind, kind, keys["otx"])] = "otx"
            queried.append("otx")
        if keys.get("urlscan") and kind in ("domain", "url"):
            futures[executor.submit(_urlscan_query, ind, kind, keys["urlscan"])] = "urlscan"
            queried.append("urlscan")

        total_futures   = len(futures)
        completed_count = 0

        for future in as_completed(futures):
            name = futures[future]
            try:
                res = future.result()
                if res is not None:
                    results[name] = res
            except Exception as e:
                log.error("provider %s: %s", name, e)

            completed_count += 1
            is_last = completed_count == total_futures

            partial = _build_result(ind, kind, ioc, results, queried)
            partial["event"]                   = "final" if is_last else "partial"
            partial["provider_just_completed"] = name
            yield partial

        if total_futures == 0:
            out = _build_result(ind, kind, ioc, results, queried)
            out["event"] = "final"
            yield out

    finally:
        executor.shutdown(wait=False)


# ---------------------------------------------------------------------------
# Scan (non-streaming)
# ---------------------------------------------------------------------------

def scan(raw: str, keys: dict, force: bool = False) -> dict:
    """Run all providers to completion and return the final result dict."""
    ioc = detect_ioc(raw)
    if not ioc["valid"]:
        return {"error": ioc["error"], "indicator": raw}

    ind  = ioc["indicator"]
    kind = ioc["type"]

    if not force:
        hit = cache_get(ind, kind)
        if hit:
            log.info("cache hit  %s", ind)
            return hit

    results: dict = {}
    queried: list = []

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures: dict = {}
        if keys.get("vt"):
            futures[executor.submit(_vt_query, ind, kind, keys["vt"])] = "virustotal"
            queried.append("virustotal")
        if keys.get("abuse") and kind == "ip":
            futures[executor.submit(_abuse_query, ind, keys["abuse"])] = "abuseipdb"
            queried.append("abuseipdb")
        if keys.get("otx"):
            futures[executor.submit(_otx_query, ind, kind, keys["otx"])] = "otx"
            queried.append("otx")
        if keys.get("urlscan") and kind in ("domain", "url"):
            futures[executor.submit(_urlscan_query, ind, kind, keys["urlscan"])] = "urlscan"
            queried.append("urlscan")

        for future in as_completed(futures):
            name = futures[future]
            try:
                res = future.result()
                if res is not None:
                    results[name] = res
            except Exception as e:
                log.error("provider %s: %s", name, e)

    out = _build_result(ind, kind, ioc, results, queried)
    cache_set(ind, kind, out)
    try:
        history_add(out)
    except Exception as e:
        log.warning("history insert: %s", e)
    return out


# ---------------------------------------------------------------------------
# Result builder (shared by streaming and non-streaming paths)
# ---------------------------------------------------------------------------

def _build_result(ind: str, kind: str, ioc: dict, results: dict, queried: list) -> dict:
    """Assemble a result dict from the current set of provider responses."""
    vt  = results.get("virustotal") or {}
    ab  = results.get("abuseipdb")  or {}
    otx = results.get("otx")        or {}
    us  = results.get("urlscan")    or {}

    meta: dict = {
        "country":      vt.get("country")      or ab.get("country")  or us.get("country"),
        "country_name": ab.get("country_name", "") or otx.get("country_name", ""),
        "isp":          ab.get("isp", "")      or us.get("asnname", ""),
        "usage_type":   ab.get("usage_type", ""),
        "asn":          vt.get("asn")           or otx.get("asn", "") or us.get("asn", ""),
        "as_owner":     vt.get("as_owner", "")  or us.get("asnname", ""),
    }

    if kind == "domain":
        try:
            meta["resolved_ip"] = socket.gethostbyname(ind)
        except Exception:
            meta["resolved_ip"] = us.get("ip") or None
        if vt.get("registrar"):
            meta["registrar"] = vt["registrar"]

    if kind == "url":
        parsed = urlparse(ind)
        meta["url_domain"] = parsed.netloc
        meta["url_path"]   = parsed.path
        if vt.get("final_url"):
            meta["final_url"] = vt["final_url"]
        if vt.get("title"):
            meta["page_title"] = vt["title"]
        if us.get("title") and not meta.get("page_title"):
            meta["page_title"] = us["title"]

    if us.get("screenshot_url"):
        meta["screenshot_url"] = us["screenshot_url"]
        meta["urlscan_result"] = us.get("result_url", "")
    if us.get("server"):
        meta["server"] = us["server"]
    if us.get("ip"):
        meta["hosting_ip"] = us["ip"]
    if us.get("tls_issuer"):
        meta["tls_issuer"] = us["tls_issuer"]

    verdict, score, colour = _score(results)

    out: dict = {
        "indicator":         ind,
        "type":              kind,
        "verdict":           verdict,
        "score":             score,
        "colour":            colour,
        "meta":              meta,
        "providers":         results,
        "queried_providers": queried,
        "scanned_at":        datetime.now(timezone.utc).isoformat(),
    }
    if kind == "hash":
        out["hash_type"] = ioc.get("hash_type", "unknown")
    return out
