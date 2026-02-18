"""
ThreatPulse · app.py

Flask application: routes, streaming endpoints, image proxy, CSV export.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import urllib.request
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse as _urlparse

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from core import (
    VERSION,
    cache_set,
    detect_ioc,
    get_analytics,
    history_add,
    history_search,
    init_db,
    scan,
    scan_stream,
)

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("threat_pulse")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

@app.after_request
def security_headers(response):
    response.headers["X-Frame-Options"]        = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"]        = "no-referrer"
    response.headers["X-XSS-Protection"]       = "1; mode=block"
    return response


# ---------------------------------------------------------------------------
# Image proxy helpers (SSRF hardening: no redirects allowed)
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_proxy_opener = urllib.request.build_opener(_NoRedirect)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _keys() -> dict:
    return {
        "vt":      os.getenv("VIRUSTOTAL_API_KEY", "").strip() or None,
        "abuse":   os.getenv("ABUSEIPDB_API_KEY",  "").strip() or None,
        "otx":     os.getenv("OTX_API_KEY",        "").strip() or None,
        "urlscan": os.getenv("URLSCAN_API_KEY",    "").strip() or None,
    }


def _require_key(fn):
    """Decorator: reject requests when no API keys are configured."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not any(_keys().values()):
            return jsonify(error=(
                "No API keys configured. "
                "Copy .env.example to .env and add at least one key."
            )), 503
        return fn(*args, **kwargs)
    return wrapper


def _json_err(msg: str, code: int = 400):
    return jsonify(error=msg), code


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html", version=VERSION)


@app.get("/api/status")
def api_status():
    k = _keys()
    return jsonify(
        version=VERSION,
        providers={
            "virustotal": bool(k["vt"]),
            "abuseipdb":  bool(k["abuse"]),
            "otx":        bool(k["otx"]),
            "urlscan":    bool(k["urlscan"]),
        },
    )


@app.post("/api/scan")
@_require_key
def api_scan():
    """Single IOC scan — streams partial results via Server-Sent Events."""
    body  = request.get_json(silent=True) or {}
    raw   = (body.get("indicator") or "").strip()
    if not raw:
        return _json_err("No indicator provided")
    force = bool(body.get("force", False))

    def generate():
        last = None
        try:
            for partial in scan_stream(raw, _keys(), force=force):
                yield f"data: {json.dumps(partial)}\n\n"
                last = partial
        except Exception as e:
            log.error("scan_stream error: %s", e)
            yield f"data: {json.dumps({'event': 'error', 'error': str(e), 'indicator': raw})}\n\n"
            return

        # Persist to cache and history after the stream completes
        if last and last.get("event") == "final" and not last.get("cached"):
            try:
                cache_set(last["indicator"], last["type"], last)
                history_add(last)
                log.info(
                    "saved  [%s] %s → %s (score %s)",
                    last.get("type", "?"), last["indicator"],
                    last.get("verdict"), last.get("score"),
                )
            except Exception as e:
                log.warning("persist error: %s", e)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/bulk")
@_require_key
def api_bulk():
    """Bulk IOC scan — streams results for each indicator via Server-Sent Events."""
    if "file" not in request.files:
        return _json_err("No file attached")

    raw   = request.files["file"].read().decode("utf-8", errors="ignore")
    lines = [l.strip() for l in raw.splitlines() if l.strip() and not l.startswith("#")]

    if not lines:
        return _json_err("File is empty")
    if len(lines) > 500:
        return _json_err(f"Too many indicators ({len(lines)}). Maximum is 500.")

    lines = list(dict.fromkeys(lines))  # deduplicate while preserving order
    keys  = _keys()

    def generate():
        yield f"data: {json.dumps({'event': 'start', 'total': len(lines)})}\n\n"
        results = []
        for i, line in enumerate(lines, 1):
            result = scan(line, keys)
            results.append(result)
            yield f"data: {json.dumps({'event': 'result', 'index': i, 'total': len(lines), 'data': result})}\n\n"

        yield f"data: {json.dumps({'event': 'done', 'total': len(results), 'malicious': sum(1 for r in results if r.get('verdict') == 'Malicious'), 'suspicious': sum(1 for r in results if r.get('verdict') == 'Suspicious'), 'clean': sum(1 for r in results if r.get('verdict') == 'Clean')})}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/history")
def api_history():
    rows = history_search(
        q        = request.args.get("q",        ""),
        verdict  = request.args.get("verdict",  ""),
        ioc_type = request.args.get("ioc_type", ""),
        limit    = min(int(request.args.get("limit",  50)), 1000),
        offset   = int(request.args.get("offset", 0)),
    )
    # Strip the raw result_json blob from the API response (full detail is in 'full')
    cleaned = [{k: v for k, v in r.items() if k != "result_json"} for r in rows]
    return jsonify(results=cleaned, total=len(cleaned))


@app.get("/api/history/<int:row_id>")
def api_history_item(row_id: int):
    """Fetch full detail for a single history entry."""
    from core import _db
    with _db() as c:
        row = c.execute("SELECT * FROM history WHERE id=?", (row_id,)).fetchone()
    if not row:
        return _json_err("Not found", 404)
    d = dict(row)
    if d.get("result_json"):
        try:
            d["full"] = json.loads(d["result_json"])
        except Exception:
            d["full"] = {}
    else:
        d["full"] = {}
    return jsonify(d)


@app.get("/api/analytics")
def api_analytics():
    return jsonify(get_analytics(ioc_type=request.args.get("ioc_type", "")))


@app.get("/api/export/csv")
def api_export_csv():
    """Export scan history as a CSV file."""
    rows = history_search(
        q        = request.args.get("q",        ""),
        verdict  = request.args.get("verdict",  ""),
        ioc_type = request.args.get("ioc_type", ""),
        limit    = 10_000,
    )

    fieldnames = [
        "indicator", "ioc_type", "verdict", "score", "country", "country_name",
        "isp", "usage_type", "asn", "as_owner",
        "vt_malicious", "vt_suspicious", "vt_harmless", "vt_total",
        "abuse_score", "abuse_reports", "abuse_categories",
        "otx_pulses", "otx_families", "otx_actors",
        "urlscan_score", "urlscan_malicious", "urlscan_categories",
        "urlscan_result_url", "urlscan_screenshot_url",
        "hash_type", "file_type", "file_size", "threat_label",
        "resolved_ip", "registrar", "url_domain", "page_title",
        "server", "hosting_ip", "scanned_at",
    ]

    buf = io.StringIO()
    w   = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    w.writeheader()

    for row in rows:
        full = row.get("full") or {}
        meta = full.get("meta") or {}
        prov = full.get("providers") or {}
        vt   = prov.get("virustotal") or {}
        ab   = prov.get("abuseipdb")  or {}
        otx  = prov.get("otx")        or {}
        us   = prov.get("urlscan")    or {}

        w.writerow({
            "indicator":               row.get("indicator", ""),
            "ioc_type":                row.get("ioc_type", ""),
            "verdict":                 row.get("verdict", ""),
            "score":                   row.get("score", ""),
            "country":                 meta.get("country",      row.get("country", "")),
            "country_name":            meta.get("country_name", ""),
            "isp":                     meta.get("isp",          row.get("isp", "")),
            "usage_type":              meta.get("usage_type",   ""),
            "asn":                     meta.get("asn",          ""),
            "as_owner":                meta.get("as_owner",     ""),
            "vt_malicious":            vt.get("malicious",  ""),
            "vt_suspicious":           vt.get("suspicious", ""),
            "vt_harmless":             vt.get("harmless",   ""),
            "vt_total":                vt.get("total",      ""),
            "abuse_score":             ab.get("score",      ""),
            "abuse_reports":           ab.get("reports",    ""),
            "abuse_categories":        "; ".join(ab.get("categories",   [])),
            "otx_pulses":              otx.get("count",     ""),
            "otx_families":            "; ".join(otx.get("malware_families", [])),
            "otx_actors":              "; ".join(otx.get("threat_actors",    [])),
            "urlscan_score":           us.get("score",     ""),
            "urlscan_malicious":       us.get("malicious", ""),
            "urlscan_categories":      "; ".join(us.get("categories", [])),
            "urlscan_result_url":      us.get("result_url",         ""),
            "urlscan_screenshot_url":  meta.get("screenshot_url",   ""),
            "hash_type":               full.get("hash_type",        ""),
            "file_type":               vt.get("file_type",          ""),
            "file_size":               vt.get("file_size",          ""),
            "threat_label":            vt.get("threat_label",       ""),
            "resolved_ip":             meta.get("resolved_ip",      ""),
            "registrar":               meta.get("registrar",        ""),
            "url_domain":              meta.get("url_domain",       ""),
            "page_title":              meta.get("page_title",       ""),
            "server":                  meta.get("server",           ""),
            "hosting_ip":              meta.get("hosting_ip",       ""),
            "scanned_at":              row.get("scanned_at",        ""),
        })

    filename = f"threat_pulse_{datetime.now(timezone.utc).date()}.csv"
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.get("/api/proxy/image")
def api_proxy_image():
    """
    Server-side proxy for urlscan.io screenshots.
    Proxying avoids browser CORS / canvas-taint issues for screenshot capture.
    Redirects are disabled to prevent SSRF via open redirects on urlscan's CDN.
    """
    url = request.args.get("url", "").strip()
    if not url:
        return _json_err("No url parameter", 400)

    host = _urlparse(url).hostname or ""
    if not (host == "urlscan.io" or host.endswith(".urlscan.io")):
        return _json_err("Forbidden host", 403)

    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"ThreatPulse/{VERSION}"})
        with _proxy_opener.open(req, timeout=15) as resp:
            data = resp.read()
            ct   = resp.headers.get("Content-Type", "image/png")
        return Response(data, mimetype=ct, headers={
            "Cache-Control":               "public, max-age=3600",
            "Access-Control-Allow-Origin": "*",
        })
    except Exception as e:
        log.warning("proxy error for %s: %s", url, e)
        return _json_err(f"Proxy fetch failed: {e}", 502)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    port  = int(os.getenv("PORT", 5000))
    debug = os.getenv("DEBUG", "0") == "1"
    log.info("─" * 50)
    log.info("  ThreatPulse v%s", VERSION)
    log.info("  http://localhost:%d", port)
    log.info("─" * 50)
    if debug:
        app.run(host="0.0.0.0", port=port, debug=True, use_reloader=True)
    else:
        from waitress import serve
        log.info("  Starting with waitress (production mode)")
        serve(app, host="0.0.0.0", port=port, threads=8)
