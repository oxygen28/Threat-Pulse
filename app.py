from flask import Flask, render_template, request, jsonify
from logic import scan_ip, validate_ip
from dotenv import load_dotenv
import os

# Load configuration
load_dotenv()

app = Flask(__name__)

# API Keys
KEYS = {
    "vt": os.getenv("VIRUSTOTAL_API_KEY"),
    "abuse": os.getenv("ABUSEIPDB_API_KEY"),
    "otx": os.getenv("OTX_API_KEY")
}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        # Security: Ensure at least one API key is configured
        if not any(KEYS.values()):
            return jsonify({
                "error": "Configuration Error", 
                "details": "No API keys found. Please configure at least one provider in .env"
            }), 500

        data = request.json or {}
        raw_ip = data.get("ip", "")
        
        # Flags for queue management
        skip_vt = data.get("skip_vt", False)
        skip_otx = data.get("skip_otx", False)
        
        # Logic Validation
        ip, valid = validate_ip(raw_ip)

        if not valid:
            return jsonify({"error": "Invalid IP address"}), 400

        # Execute scan
        result = scan_ip(ip, KEYS, skip_vt=skip_vt, skip_otx=skip_otx)
        return jsonify(result)

    except Exception as e:
        return jsonify({"error": "Internal Server Error", "details": str(e)}), 500

if __name__ == "__main__":
    # Disable debug in production
    app.run(host="0.0.0.0", port=5000, debug=False)
