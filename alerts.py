from database import log_alert


def generate_alert(alert_type, description, severity, file_path=None):
    """Generate a security alert."""

    log_alert(
        alert_type,
        description,
        severity,
        file_path
    )

    print(f"[{severity} ALERT] {alert_type}: {description}")