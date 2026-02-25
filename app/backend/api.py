# app/backend/api.py
import sys, os
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from app.scanner.manager import PluginManager
from app.scanner.core import run_scan_sync
import pandas as pd
import io, json, os
from openai import OpenAI

client = None
try:
    api_key = os.environ.get("OPENAI_API_KEY")
    if api_key:
        client = OpenAI(api_key=api_key)
except Exception as e:
    print(f"Warning: Failed to init OpenAI client: {e}")

app = Flask(__name__)
CORS(app)

plugin_manager = PluginManager()  # loads config/plugins.yaml
_last_results = None

@app.route("/plugins", methods=["GET"])
def plugins():
    return jsonify([p.__class__.__name__ for p in plugin_manager.get_plugins()])

@app.route("/scan", methods=["POST"])
def scan():
    global _last_results
    body = request.get_json() or {}
    url = body.get("url")
    max_pages = int(body.get("max_pages", 20))
    evasion = body.get("evasion_enabled", False)
    delay = float(body.get("delay", 0.0))
    
    if not url:
        return jsonify({"error": "url required"}), 400

    # Run scanner
    try:
        results = run_scan_sync(
            url, 
            plugin_manager, 
            max_pages=max_pages, 
            evasion_enabled=evasion, 
            delay=delay
        )
        _last_results = results
        return jsonify({"status": "ok", "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/export", methods=["GET"])
def export():
    global _last_results
    fmt = (request.args.get("format") or "json").lower()
    if _last_results is None:
        return jsonify({"error": "no scan results yet"}), 400

    # Flatten plugin results to rows
    rows = []
    for p in _last_results:
        url = p.get("url")
        meta = p.get("meta", {})
        status = meta.get("status")
        for plug in p.get("plugins", []):
            rows.append({
                "page": url,
                "status": status,
                "plugin_id": plug.get("id"),
                "title": plug.get("title"),
                "severity": plug.get("severity"),
                "details": plug.get("details")
            })

    if fmt == "csv":
        df = pd.DataFrame(rows)
        buf = io.StringIO()
        df.to_csv(buf, index=False)
        buf.seek(0)
        return send_file(io.BytesIO(buf.getvalue().encode("utf-8")),
                         mimetype="text/csv",
                         as_attachment=True,
                         download_name="scan_results.csv")
    else:
        # json
        return jsonify(rows)

@app.route("/verify-ai", methods=["POST"])
def verify_ai():
    if not client or not client.api_key:
        return jsonify({"error": "OPENAI_API_KEY not set"}), 500

    body = request.get_json() or {}
    vuln = body.get("title")
    details = body.get("details")
    
    prompt = f"""
    You are a cybersecurity expert. Analyze the following vulnerability finding:
    
    Title: {vuln}
    Details: {json.dumps(details)}
    
    Is this likely a True Positive or False Positive? Explain briefly and give a risk score (0-10).
    Return JSON: {{"status": "TP"|"FP", "confidence": "High"|"Medium"|"Low", "explanation": "..."}}
    """
    
    try:
        completion = client.chat.completions.create(
            model="gpt-3.5-turbo",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"}
        )
        content = completion.choices[0].message.content
        return jsonify(json.loads(content))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    # Run Flask dev server -- in production use gunicorn/uvicorn
    app.run(host="0.0.0.0", port=8000, debug=True)
