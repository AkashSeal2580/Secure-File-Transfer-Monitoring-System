import os
import psycopg
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")


def get_connection():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL)


def initialize_cloud_database():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS file_events (
                    id BIGSERIAL PRIMARY KEY,
                    source_event_id BIGINT UNIQUE,
                    timestamp TEXT,
                    event_type TEXT,
                    file_name TEXT,
                    source_path TEXT,
                    destination_path TEXT,
                    file_hash TEXT,
                    user_name TEXT,
                    process_name TEXT,
                    status TEXT,
                    process_id TEXT,
                    command_line TEXT,
                    process_guid TEXT UNIQUE
                )
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id BIGSERIAL PRIMARY KEY,
                    source_alert_id BIGINT UNIQUE,
                    timestamp TEXT,
                    alert_type TEXT,
                    description TEXT,
                    severity TEXT,
                    file_path TEXT,
                    status TEXT
                )
            """)


def save_cloud_file_event(event):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO file_events (
                    source_event_id, timestamp, event_type, file_name,
                    source_path, destination_path, file_hash,
                    user_name, process_name, status,
                    process_id, command_line, process_guid
                )
                VALUES (
                    %(source_event_id)s, %(timestamp)s, %(event_type)s,
                    %(file_name)s, %(source_path)s, %(destination_path)s,
                    %(file_hash)s, %(user_name)s, %(process_name)s,
                    %(status)s, %(process_id)s, %(command_line)s,
                    %(process_guid)s
                )
                ON CONFLICT DO NOTHING
            """,
                {
                    "source_event_id": event.get("id"),
                    "timestamp": event.get("timestamp"),
                    "event_type": event.get("event_type"),
                    "file_name": event.get("file_name"),
                    "source_path": event.get("source_path"),
                    "destination_path": event.get("destination_path"),
                    "file_hash": event.get("file_hash"),
                    "user_name": event.get("user_name"),
                    "process_name": event.get("process_name"),
                    "status": event.get("status"),
                    "process_id": str(event.get("process_id") or ""),
                    "command_line": event.get("command_line"),
                    "process_guid": event.get("process_guid") or None,
                },
            )


def save_cloud_alert(alert):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO security_alerts (
                    source_alert_id, timestamp, alert_type,
                    description, severity, file_path, status
                )
                VALUES (
                    %(source_alert_id)s, %(timestamp)s, %(alert_type)s,
                    %(description)s, %(severity)s, %(file_path)s, %(status)s
                )
                ON CONFLICT DO NOTHING
            """,
                {
                    "source_alert_id": alert.get("id"),
                    "timestamp": alert.get("timestamp"),
                    "alert_type": alert.get("alert_type"),
                    "description": alert.get("description"),
                    "severity": alert.get("severity"),
                    "file_path": alert.get("file_path"),
                    "status": alert.get("status"),
                },
            )


def get_cloud_file_events(limit=100):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM file_events
                WHERE event_type != 'PROCESS_CREATED'
                ORDER BY id DESC LIMIT %s
            """,
                (limit,),
            )
            columns = [desc.name for desc in cur.description]
            return [dict(zip(columns, row)) for row in cur.fetchall()]


def get_cloud_process_events(limit=100):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM file_events
                WHERE event_type = 'PROCESS_CREATED'
                ORDER BY id DESC LIMIT %s
            """,
                (limit,),
            )
            columns = [desc.name for desc in cur.description]
            return [dict(zip(columns, row)) for row in cur.fetchall()]


def get_cloud_alerts(limit=100):
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM security_alerts
                ORDER BY id DESC LIMIT %s
            """,
                (limit,),
            )
            columns = [desc.name for desc in cur.description]
            return [dict(zip(columns, row)) for row in cur.fetchall()]


def save_cloud_batch(events, alerts):
    with get_connection() as conn:
        with conn.cursor() as cur:

            for event in events:
                cur.execute(
                    """
                    INSERT INTO file_events (
                        source_event_id, timestamp, event_type,
                        file_name, source_path, destination_path,
                        file_hash, user_name, process_name, status,
                        process_id, command_line, process_guid
                    )
                    VALUES (
                        %(source_event_id)s, %(timestamp)s,
                        %(event_type)s, %(file_name)s,
                        %(source_path)s, %(destination_path)s,
                        %(file_hash)s, %(user_name)s,
                        %(process_name)s, %(status)s,
                        %(process_id)s, %(command_line)s,
                        %(process_guid)s
                    )
                    ON CONFLICT DO NOTHING
                """,
                    {
                        "source_event_id": event.get("id"),
                        "timestamp": event.get("timestamp"),
                        "event_type": event.get("event_type"),
                        "file_name": event.get("file_name"),
                        "source_path": event.get("source_path"),
                        "destination_path": event.get("destination_path"),
                        "file_hash": event.get("file_hash"),
                        "user_name": event.get("user_name"),
                        "process_name": event.get("process_name"),
                        "status": event.get("status"),
                        "process_id": str(event.get("process_id") or ""),
                        "command_line": event.get("command_line"),
                        "process_guid": event.get("process_guid") or None,
                    },
                )

            for alert in alerts:
                cur.execute(
                    """
                    INSERT INTO security_alerts (
                        source_alert_id, timestamp, alert_type,
                        description, severity, file_path, status
                    )
                    VALUES (
                        %(source_alert_id)s, %(timestamp)s,
                        %(alert_type)s, %(description)s,
                        %(severity)s, %(file_path)s, %(status)s
                    )
                    ON CONFLICT DO NOTHING
                """,
                    {
                        "source_alert_id": alert.get("id"),
                        "timestamp": alert.get("timestamp"),
                        "alert_type": alert.get("alert_type"),
                        "description": alert.get("description"),
                        "severity": alert.get("severity"),
                        "file_path": alert.get("file_path"),
                        "status": alert.get("status"),
                    },
                )
