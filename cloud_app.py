import os
import hmac

from flask import Flask, request, jsonify
from dotenv import load_dotenv

from cloud_database import (
    initialize_cloud_database,
    save_cloud_batch,
    get_cloud_file_events,
    get_cloud_process_events,
    get_cloud_alerts,
)

load_dotenv()

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024


def authenticate_request():
    expected_token = os.getenv("CLOUD_API_TOKEN", "")

    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return False

    supplied_token = auth_header[len("Bearer ") :].strip()

    return (
        bool(expected_token)
        and bool(supplied_token)
        and hmac.compare_digest(supplied_token, expected_token)
    )


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({"error": "Request body exceeds 1 MB limit"}), 413


@app.route("/health", methods=["GET"])
def health():
    return (
        jsonify({"status": "online", "service": "Secure File Monitoring Cloud API"}),
        200,
    )


@app.route("/api/ingest", methods=["POST"])
def ingest_events():

    if not authenticate_request():
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Valid JSON object required"}), 400

    events = data.get("events", [])
    alerts = data.get("alerts", [])

    if not isinstance(events, list) or not isinstance(alerts, list):
        return jsonify({"error": "Events and alerts must be lists"}), 400

    if len(events) > 100 or len(alerts) > 100:
        return jsonify({"error": "Maximum 100 events and 100 alerts per batch"}), 400

    if not all(isinstance(item, dict) for item in events + alerts):
        return jsonify({"error": "Every event and alert must be an object"}), 400

    try:
        save_cloud_batch(events, alerts)

        return (
            jsonify(
                {
                    "status": "success",
                    "events_received": len(events),
                    "alerts_received": len(alerts),
                }
            ),
            201,
        )

    except Exception:
        app.logger.exception("Cloud batch insertion failed")

        return jsonify({"error": "Failed to store submitted data"}), 500


@app.route("/api/events", methods=["GET"])
def events():

    if not authenticate_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_file_events()), 200

    except Exception:
        app.logger.exception("Events retrieval failed")

        return jsonify({"error": "Unable to retrieve events"}), 500


@app.route("/api/processes", methods=["GET"])
def processes():

    if not authenticate_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_process_events()), 200

    except Exception:
        app.logger.exception("Processes retrieval failed")

        return jsonify({"error": "Unable to retrieve processes"}), 500


@app.route("/api/alerts", methods=["GET"])
def alerts():

    if not authenticate_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_alerts()), 200

    except Exception:
        app.logger.exception("Alerts retrieval failed")

        return jsonify({"error": "Unable to retrieve alerts"}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
