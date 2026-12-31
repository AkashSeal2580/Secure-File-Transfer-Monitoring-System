from flask import Flask, render_template, jsonify
from flask_cors import CORS

from database import (
    initialize_database,
    get_file_events,
    get_process_events,
    get_security_alerts,
    get_total_alert_count,
    get_total_file_event_count,
    get_total_process_event_count,
)

app = Flask(__name__)
CORS(app)


# ==============================
# MAIN DASHBOARD
# ==============================


@app.route("/")
def dashboard():
    try:
        initialize_database()

        # Fetch latest records
        file_events = get_file_events(100)
        process_events = get_process_events(100)
        alerts = get_security_alerts(100)

        # Fetch actual database counts
        total_events = get_total_file_event_count()
        total_processes = get_total_process_event_count()
        total_alerts = get_total_alert_count()

        # Debug information
        print("\n========== DASHBOARD DATA ==========")
        print("TOTAL FILE EVENTS:", total_events)
        print("TOTAL PROCESS EVENTS:", total_processes)
        print("TOTAL SECURITY ALERTS:", total_alerts)

        if file_events:
            print("FIRST FILE EVENT:", dict(file_events[0]))
        else:
            print("FIRST FILE EVENT: No records found")

        print("====================================\n")

        return render_template(
            "dashboard.html",
            events=file_events,
            process_events=process_events,
            alerts=alerts,
            total_events=total_events,
            total_alerts=total_alerts,
            total_processes=total_processes,
        )

    except Exception as error:
        print("[DASHBOARD ERROR]:", error)

        return jsonify({"status": "error", "message": str(error)}), 500


# ==============================
# FILE EVENTS API
# ==============================


@app.route("/api/events")
def api_events():
    try:
        events = get_file_events(100)

        return jsonify([dict(event) for event in events])

    except Exception as error:
        print("[FILE EVENTS API ERROR]:", error)

        return jsonify({"status": "error", "message": str(error)}), 500


# ==============================
# SECURITY ALERTS API
# ==============================


@app.route("/api/alerts")
def api_alerts():
    try:
        alerts = get_security_alerts(100)

        return jsonify([dict(alert) for alert in alerts])

    except Exception as error:
        print("[ALERTS API ERROR]:", error)

        return jsonify({"status": "error", "message": str(error)}), 500


# ==============================
# PROCESS MONITORING API
# ==============================


@app.route("/api/processes")
def api_processes():
    try:
        processes = get_process_events(100)

        return jsonify([dict(process) for process in processes])

    except Exception as error:
        print("[PROCESS API ERROR]:", error)

        return jsonify({"status": "error", "message": str(error)}), 500


# ==============================
# RUN APPLICATION
# ==============================

if __name__ == "__main__":

    initialize_database()

    print("\n======================================")
    print(" SECURE FILE MONITORING SYSTEM")
    print(" Dashboard: http://127.0.0.1:5000")
    print("======================================\n")

    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
