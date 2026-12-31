import os
import hmac
import secrets

from flask import Flask, request, jsonify, render_template, redirect, url_for, flash
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash
from dotenv import load_dotenv

from cloud_database import (
    save_cloud_batch,
    get_cloud_file_events,
    get_cloud_process_events,
    get_cloud_alerts,
)

load_dotenv()

app = Flask(
    __name__,
    template_folder="cloud_dashboard/templates",
    static_folder="cloud_dashboard/static",
)

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("RENDER", "").lower() == "true"

csrf = CSRFProtect(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


class DashboardUser(UserMixin):
    def __init__(self, username):
        self.id = username


@login_manager.user_loader
def load_user(user_id):
    configured_username = os.getenv("DASHBOARD_USERNAME", "")

    if configured_username and hmac.compare_digest(user_id, configured_username):
        return DashboardUser(user_id)

    return None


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


def api_authorized():
    return authenticate_request() or current_user.is_authenticated


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({"error": "Request body exceeds 1 MB limit"}), 413


@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        expected_username = os.getenv("DASHBOARD_USERNAME", "")
        password_hash = os.getenv("DASHBOARD_PASSWORD_HASH", "")

        if not expected_username or not password_hash:
            return "Dashboard credentials are not configured.", 503

        username_valid = hmac.compare_digest(username, expected_username)

        try:
            password_valid = check_password_hash(password_hash, password)
        except (ValueError, TypeError):
            password_valid = False

        if username_valid and password_valid:
            login_user(DashboardUser(expected_username))
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/health", methods=["GET"])
def health():
    return (
        jsonify({"status": "online", "service": "Secure File Monitoring Cloud API"}),
        200,
    )


@app.route("/api/ingest", methods=["POST"])
@csrf.exempt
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
    if not api_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_file_events()), 200
    except Exception:
        app.logger.exception("Events retrieval failed")
        return jsonify({"error": "Unable to retrieve events"}), 500


@app.route("/api/processes", methods=["GET"])
def processes():
    if not api_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_process_events()), 200
    except Exception:
        app.logger.exception("Processes retrieval failed")
        return jsonify({"error": "Unable to retrieve processes"}), 500


@app.route("/api/alerts", methods=["GET"])
def alerts():
    if not api_authorized():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        return jsonify(get_cloud_alerts()), 200
    except Exception:
        app.logger.exception("Alerts retrieval failed")
        return jsonify({"error": "Unable to retrieve alerts"}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
