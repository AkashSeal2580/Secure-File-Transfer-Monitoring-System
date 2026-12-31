import subprocess
import re
import time

from database import initialize_database, log_file_event

POLL_INTERVAL = 5
MAX_EVENTS = 100


def get_sysmon_process_events():

    command = [
        "wevtutil",
        "qe",
        "Microsoft-Windows-Sysmon/Operational",
        "/q:*[System[(EventID=1)]]",
        "/rd:true",
        f"/c:{MAX_EVENTS}",
        "/f:text",
    ]

    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)

    except subprocess.TimeoutExpired:
        print("[WARNING] Sysmon query timed out.")
        return

    if result.returncode != 0:
        print("[ERROR] Unable to read Sysmon events:")
        print(result.stderr)
        return

    output = result.stdout

    if not output.strip():
        return

    events = re.split(r"(?=Event\[\d+\])", output)

    saved_count = 0
    duplicate_count = 0
    filtered_count = 0

    # Sysmon returns newest first. Process oldest first.
    events.reverse()

    for event in events:

        if "Process Create:" not in event:
            continue

        description = event.split("Description:", 1)[-1]

        def get_value(field):
            match = re.search(
                rf"^{re.escape(field)}:\s*(.*)$", description, re.MULTILINE
            )
            return match.group(1).strip() if match else "Unknown"

        application = get_value("Image")
        process_id = get_value("ProcessId")
        process_guid = get_value("ProcessGuid")
        command_line = get_value("CommandLine")
        parent_process = get_value("ParentImage")
        user = get_value("User")

        if application == "Unknown" or process_guid == "Unknown":
            continue

        process_name = application.split("\\")[-1]

        command_lower = command_line.lower()
        parent_lower = parent_process.lower()
        process_lower = process_name.lower()

        # Ignore this monitoring tool's own Sysmon query.
        if (
            process_lower == "wevtutil.exe"
            and "microsoft-windows-sysmon/operational" in command_lower
        ):
            filtered_count += 1
            continue

        # Ignore repetitive BlueStacks tasklist checks.
        if process_lower == "tasklist.exe" and (
            "bluestacks x.exe" in command_lower or "hd-player.exe" in command_lower
        ):
            filtered_count += 1
            continue

        # Ignore BlueStacks health-check command processes.
        if (
            process_lower == "cmd.exe"
            and "bluestacksservices.exe" in parent_lower
            and (
                "bluestacks x.exe" in command_lower or "hd-player.exe" in command_lower
            )
        ):
            filtered_count += 1
            continue

        # Ignore generic console-host records launched by cmd.exe.
        # Other conhost records are retained.
        if (
            process_lower == "conhost.exe"
            and parent_lower.endswith("\\cmd.exe")
            and "0xffffffff -forcev1" in command_lower
        ):
            filtered_count += 1
            continue

        # Save useful process event.
        inserted = log_file_event(
            event_type="PROCESS_CREATED",
            file_name=process_name,
            source_path=application,
            user_name=user,
            process_name=parent_process,
            status="DETECTED",
            process_id=process_id,
            command_line=command_line,
            process_guid=process_guid,
        )

        if inserted:
            saved_count += 1
            print("[NEW PROCESS]", process_name, "| PID:", process_id)
        else:
            duplicate_count += 1

    if saved_count or duplicate_count or filtered_count:
        print(
            f"\nNew: {saved_count} | "
            f"Duplicates skipped: {duplicate_count} | "
            f"Filtered: {filtered_count}"
        )


def start_process_monitoring():

    initialize_database()

    print("\n=== CONTINUOUS SYSMON PROCESS MONITORING ===")
    print(f"Checking latest {MAX_EVENTS} events every {POLL_INTERVAL} seconds.")
    print("Duplicate ProcessGuid protection enabled.")
    print("Press CTRL+C to stop.\n")

    try:
        while True:
            get_sysmon_process_events()
            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\nProcess monitoring stopped.")


if __name__ == "__main__":
    start_process_monitoring()
