import os
import time
import requests
from dotenv import load_dotenv
from database import get_connection

load_dotenv()

CLOUD_API_URL = os.getenv("CLOUD_API_URL", "http://127.0.0.1:5001").rstrip("/")

CLOUD_API_TOKEN = os.getenv("CLOUD_API_TOKEN", "")

BATCH_SIZE = 100
SYNC_INTERVAL = 5


def get_max_id(cursor, table):
    cursor.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}")
    return cursor.fetchone()[0]


def initialize_sync_state():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cloud_sync_state (
            id INTEGER PRIMARY KEY,
            last_file_event_id INTEGER NOT NULL,
            last_alert_id INTEGER NOT NULL
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM cloud_sync_state")
    exists = cursor.fetchone()[0]

    if not exists:
        last_event = get_max_id(cursor, "file_events")
        last_alert = get_max_id(cursor, "security_alerts")

        cursor.execute(
            """
            INSERT INTO cloud_sync_state
            (id, last_file_event_id, last_alert_id)
            VALUES (1, ?, ?)
        """,
            (last_event, last_alert),
        )

        print("[INITIALIZED] Existing records will be skipped.")

    conn.commit()
    conn.close()


def get_pending_records(table, last_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        f"SELECT * FROM {table} WHERE id > ? ORDER BY id ASC LIMIT ?",
        (last_id, BATCH_SIZE),
    )

    columns = [item[0] for item in cursor.description]
    records = [dict(zip(columns, row)) for row in cursor.fetchall()]

    conn.close()
    return records


def get_sync_state():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT last_file_event_id, last_alert_id
        FROM cloud_sync_state
        WHERE id = 1
    """)

    row = cursor.fetchone()
    conn.close()

    return row[0], row[1]


def update_sync_state(event_id=None, alert_id=None):
    conn = get_connection()
    cursor = conn.cursor()

    if event_id is not None:
        cursor.execute(
            """
            UPDATE cloud_sync_state
            SET last_file_event_id = ?
            WHERE id = 1
        """,
            (event_id,),
        )

    if alert_id is not None:
        cursor.execute(
            """
            UPDATE cloud_sync_state
            SET last_alert_id = ?
            WHERE id = 1
        """,
            (alert_id,),
        )

    conn.commit()
    conn.close()


def sync_once():
    last_event_id, last_alert_id = get_sync_state()

    events = get_pending_records("file_events", last_event_id)
    alerts = get_pending_records("security_alerts", last_alert_id)

    if not events and not alerts:
        return

    payload = {"events": events, "alerts": alerts}

    response = requests.post(
        CLOUD_API_URL + "/api/ingest",
        json=payload,
        headers={"Authorization": f"Bearer {CLOUD_API_TOKEN}"},
        timeout=30,
    )

    response.raise_for_status()

    if events:
        update_sync_state(event_id=events[-1]["id"])

    if alerts:
        update_sync_state(alert_id=alerts[-1]["id"])

    print(f"[SYNC SUCCESS] Events: {len(events)}, " f"Alerts: {len(alerts)}")


def main():
    if not CLOUD_API_TOKEN:
        print("[ERROR] CLOUD_API_TOKEN is missing from .env")
        return

    initialize_sync_state()

    print("[CLOUD SYNC STARTED]")
    print("API:", CLOUD_API_URL)
    print("Interval:", SYNC_INTERVAL, "seconds")

    while True:
        try:
            sync_once()
        except requests.RequestException as error:
            print("[NETWORK/API ERROR]", type(error).__name__)
        except Exception as error:
            print("[SYNC ERROR]", type(error).__name__)

        time.sleep(SYNC_INTERVAL)


if __name__ == "__main__":
    main()
