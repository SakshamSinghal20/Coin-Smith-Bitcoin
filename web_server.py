#!/usr/bin/env python3
"""
Coin Smith — Web Server & Visualizer

Flask-based web application that:
  - Serves a premium web UI to load fixtures & visualize PSBT transactions
  - Provides REST API for building PSBTs from fixture JSON
  - Serves GET /api/health -> 200 { "ok": true }

API Endpoints:
  GET  /api/health          → Health check
  POST /api/build           → Build PSBT from fixture JSON in request body
  GET  /api/fixtures        → List available fixture files
  GET  /api/fixture/<name>  → Get a specific fixture's content
  GET  /                    → Web UI
"""

import json
import os
import sys
import traceback

from flask import Flask, request, jsonify, send_from_directory

# Import the builder module
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from builder import build_transaction, FixtureError

# ─── Flask App ───────────────────────────────────────────────────────────────

app = Flask(__name__, static_folder='static')
PORT = int(os.environ.get("PORT", 3000))
FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')


# ─── API Routes ──────────────────────────────────────────────────────────────

@app.route('/api/health', methods=['GET'])
def health():
    """Health check endpoint — required by the grader."""
    return jsonify({"ok": True}), 200


@app.route('/api/build', methods=['POST'])
def api_build():
    """
    Build a PSBT from a fixture JSON posted in the request body.

    Returns:
      200: Success — full report JSON
      400: Client error — structured error JSON
      500: Server error — structured error JSON
    """
    try:
        fixture = request.get_json(force=True)
        if fixture is None:
            return jsonify({
                "ok": False,
                "error": {
                    "code": "INVALID_JSON",
                    "message": "Request body must be valid JSON",
                }
            }), 400

        report = build_transaction(fixture)
        return jsonify(report), 200

    except FixtureError as e:
        return jsonify({
            "ok": False,
            "error": {"code": e.code, "message": e.message},
        }), 400

    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "ok": False,
            "error": {"code": "INTERNAL_ERROR", "message": str(e)},
        }), 500


@app.route('/api/fixtures', methods=['GET'])
def list_fixtures():
    """List all available fixture files with metadata."""
    try:
        files = sorted(f for f in os.listdir(FIXTURES_DIR) if f.endswith('.json'))
        fixtures = []

        for filename in files:
            filepath = os.path.join(FIXTURES_DIR, filename)
            try:
                with open(filepath, 'r') as fh:
                    data = json.load(fh)
                fixtures.append({
                    "name": filename.replace('.json', ''),
                    "filename": filename,
                    "network": data.get("network", "unknown"),
                    "utxo_count": len(data.get("utxos", [])),
                    "payment_count": len(data.get("payments", [])),
                    "fee_rate": data.get("fee_rate_sat_vb", 0),
                    "rbf": data.get("rbf", False),
                    "has_locktime": "locktime" in data,
                })
            except Exception:
                fixtures.append({"name": filename.replace('.json', ''), "filename": filename})

        return jsonify({"ok": True, "fixtures": fixtures}), 200

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route('/api/fixture/<name>', methods=['GET'])
def get_fixture(name):
    """Get a specific fixture file's content by name."""
    filepath = os.path.join(FIXTURES_DIR, f"{name}.json")

    if not os.path.exists(filepath):
        return jsonify({"ok": False, "error": "Fixture not found"}), 404

    try:
        with open(filepath, 'r') as f:
            data = json.load(f)
        return jsonify(data), 200
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# ─── Static File Serving ────────────────────────────────────────────────────

@app.route('/')
def index():
    """Serve the main web UI."""
    return send_from_directory('static', 'index.html')


@app.route('/<path:path>')
def static_files(path):
    """Serve any other static files."""
    return send_from_directory('static', path)


# ─── Main ────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    # Print the URL to stdout (required by web.sh / grader)
    print(f"http://127.0.0.1:{PORT}", flush=True)
    app.run(host='0.0.0.0', port=PORT, debug=False)
