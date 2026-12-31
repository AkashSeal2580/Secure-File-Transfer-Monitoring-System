import sqlite3
import os
from datetime import datetime, timedelta

# ==================================================
# DATABASE CONFIGURATION
# ==================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "logs", "security.db")


# ==================================================
# DATABASE CONNECTION
# ==================================================


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")

    return conn


# ==================================================
# DATABASE INITIALIZATION
# ==================================================


def initialize_database():

    conn = get_connection()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS file_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_name TEXT,
                source_path TEXT,
                destination_path TEXT,
                file_hash TEXT,
                user_name TEXT,
                process_name TEXT,
                status TEXT DEFAULT 'NORMAL',
                process_id TEXT,
                command_line TEXT,
                process_guid TEXT
            )
        """)

        # Check existing columns
        columns = {
            row["name"]
            for row in cursor.execute("PRAGMA table_info(file_events)").fetchall()
        }

        # Add missing columns
        if "process_id" not in columns:
            cursor.execute("ALTER TABLE file_events ADD COLUMN process_id TEXT")

        if "command_line" not in columns:
            cursor.execute("ALTER TABLE file_events ADD COLUMN command_line TEXT")

        if "process_guid" not in columns:
            cursor.execute("ALTER TABLE file_events ADD COLUMN process_guid TEXT")

        # Prevent duplicate Sysmon process records
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_unique_process_guid
            ON file_events(process_guid)
            WHERE process_guid IS NOT NULL
        """)

        # Integrity records
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS integrity_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )
        """)

        # Security alerts
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT DEFAULT 'MEDIUM',
                file_path TEXT,
                status TEXT DEFAULT 'OPEN'
            )
        """)

        conn.commit()

        print("[DATABASE] Initialized successfully")

    except sqlite3.Error as error:
        conn.rollback()
        print("[DATABASE ERROR]", error)
        raise

    finally:
        conn.close()


# ==================================================
# LOG FILE AND PROCESS EVENTS
# ==================================================


def log_file_event(
    event_type,
    file_name=None,
    source_path=None,
    destination_path=None,
    file_hash=None,
    user_name=None,
    process_name=None,
    status="NORMAL",
    process_id=None,
    command_line=None,
    process_guid=None,
):

    conn = get_connection()

    try:

        timestamp = datetime.now().astimezone().isoformat()

        query = """
            INSERT INTO file_events (
                timestamp,
                event_type,
                file_name,
                source_path,
                destination_path,
                file_hash,
                user_name,
                process_name,
                status,
                process_id,
                command_line,
                process_guid
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """

        values = (
            timestamp,
            event_type,
            file_name,
            source_path,
            destination_path,
            file_hash,
            user_name,
            process_name,
            status,
            process_id,
            command_line,
            process_guid,
        )

        if event_type == "PROCESS_CREATED" and process_guid:
            query = query.replace("INSERT INTO", "INSERT OR IGNORE INTO", 1)

        cursor = conn.execute(query, values)

        conn.commit()

        return cursor.rowcount == 1

    except sqlite3.Error as error:

        conn.rollback()
        print("[DATABASE ERROR]", error)

        return False

    finally:
        conn.close()


# ==================================================
# LOG SECURITY ALERTS
# ==================================================


def log_alert(alert_type, description, severity="MEDIUM", file_path=None):

    conn = get_connection()

    try:

        conn.execute("BEGIN IMMEDIATE")

        current_time = datetime.now().astimezone()

        cutoff_time = (current_time - timedelta(seconds=30)).isoformat()

        existing_alert = conn.execute(
            """
            SELECT id
            FROM security_alerts
            WHERE alert_type = ?
              AND severity = ?
              AND file_path IS ?
              AND timestamp >= ?
            ORDER BY id DESC
            LIMIT 1
        """,
            (alert_type, severity, file_path, cutoff_time),
        ).fetchone()

        if existing_alert:

            conn.commit()

            print("[DUPLICATE ALERT SKIPPED]", alert_type)

            return False

        conn.execute(
            """
            INSERT INTO security_alerts (
                timestamp,
                alert_type,
                description,
                severity,
                file_path
            )
            VALUES (?, ?, ?, ?, ?)
        """,
            (current_time.isoformat(), alert_type, description, severity, file_path),
        )

        conn.commit()

        print("[ALERT SAVED]", alert_type)

        return True

    except sqlite3.Error as error:

        conn.rollback()
        print("[DATABASE ERROR]", error)

        return False

    finally:
        conn.close()


# ==================================================
# GET FILE EVENTS
# Excludes PROCESS_CREATED
# ==================================================


def get_file_events(limit=100):

    conn = get_connection()

    try:

        rows = conn.execute(
            """
            SELECT *
            FROM file_events
            WHERE event_type != 'PROCESS_CREATED'
            ORDER BY id DESC
            LIMIT ?
        """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


# ==================================================
# GET PROCESS EVENTS
# Only PROCESS_CREATED
# ==================================================


def get_process_events(limit=100):

    conn = get_connection()

    try:

        rows = conn.execute(
            """
            SELECT *
            FROM file_events
            WHERE event_type = 'PROCESS_CREATED'
            ORDER BY id DESC
            LIMIT ?
        """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


# ==================================================
# GET SECURITY ALERTS
# ==================================================


def get_security_alerts(limit=100):

    conn = get_connection()

    try:

        rows = conn.execute(
            """
            SELECT *
            FROM security_alerts
            ORDER BY id DESC
            LIMIT ?
        """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


# ==================================================
# TOTAL ALERT COUNT
# ==================================================


def get_total_alert_count():

    conn = get_connection()

    try:

        row = conn.execute("""
            SELECT COUNT(*) AS total
            FROM security_alerts
        """).fetchone()

        return row["total"]

    finally:
        conn.close()


# ==================================================
# TOTAL FILE EVENT COUNT
# Excludes PROCESS_CREATED
# ==================================================


def get_total_file_event_count():

    conn = get_connection()

    try:

        row = conn.execute("""
            SELECT COUNT(*) AS total
            FROM file_events
            WHERE event_type != 'PROCESS_CREATED'
        """).fetchone()

        return row["total"]

    finally:
        conn.close()


# ==================================================
# TOTAL PROCESS EVENT COUNT
# ==================================================


def get_total_process_event_count():

    conn = get_connection()

    try:

        row = conn.execute("""
            SELECT COUNT(*) AS total
            FROM file_events
            WHERE event_type = 'PROCESS_CREATED'
        """).fetchone()

        return row["total"]

    finally:
        conn.close()


# ==================================================
# SAVE FILE INTEGRITY RECORD
# ==================================================


def save_integrity_record(file_path, sha256_hash):

    conn = get_connection()

    try:

        conn.execute(
            """
            INSERT INTO integrity_records (
                file_path,
                sha256_hash,
                recorded_at
            )
            VALUES (?, ?, ?)
        """,
            (file_path, sha256_hash, datetime.now().astimezone().isoformat()),
        )

        conn.commit()

    except sqlite3.Error as error:

        conn.rollback()
        print("[DATABASE ERROR]", error)

    finally:
        conn.close()


# ==================================================
# GET LATEST INTEGRITY RECORD
# ==================================================


def get_latest_integrity_record(file_path):

    conn = get_connection()

    try:

        row = conn.execute(
            """
            SELECT *
            FROM integrity_records
            WHERE file_path = ?
            ORDER BY id DESC
            LIMIT 1
        """,
            (file_path,),
        ).fetchone()

        return dict(row) if row else None

    finally:
        conn.close()


# ==================================================
# DATABASE TEST
# ==================================================

if __name__ == "__main__":

    initialize_database()

    print("\nSecure File Transfer Monitoring Database")
    print("Database location:", DB_PATH)

    print("\n========== DATABASE STATISTICS ==========")

    print("Total File Events:", get_total_file_event_count())

    print("Total Process Events:", get_total_process_event_count())

    print("Total Security Alerts:", get_total_alert_count())

    print("\nDatabase initialized successfully!")
