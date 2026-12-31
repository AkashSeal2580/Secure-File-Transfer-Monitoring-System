
import os
import time
import getpass

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from database import (
    initialize_database,
    log_file_event,
    log_alert,
    save_integrity_record,
    get_latest_integrity_record
)

from integrity import calculate_sha256, verify_integrity
from authorization import check_authorization, load_policy


class SecureFileHandler(FileSystemEventHandler):

    def __init__(self):
        super().__init__()
        self.recent_events = {}
        self.debounce_seconds = 2

    def is_duplicate_event(self, event_type, file_path, file_hash=None):

        normalized_path = os.path.normcase(
            os.path.abspath(file_path)
        )

        key = (event_type, normalized_path)
        current_time = time.time()

        previous = self.recent_events.get(key)

        if previous:
            previous_time, previous_hash = previous

            if (
                current_time - previous_time < self.debounce_seconds
                and previous_hash == file_hash
            ):
                return True

        self.recent_events[key] = (current_time, file_hash)

        return False

    def process_file_event(self, event_type, file_path, destination_path=None):

        file_path = os.path.abspath(file_path)

        observed_path = os.path.abspath(
            destination_path if destination_path else file_path
        )

        if not os.path.isfile(observed_path):
            return

        file_name = os.path.basename(observed_path)
        file_hash = calculate_sha256(observed_path)

        if self.is_duplicate_event(
            event_type,
            observed_path,
            file_hash
        ):
            print("[DUPLICATE EVENT SKIPPED]", event_type, file_name)
            return

        result = check_authorization(
            file_path,
            destination_path if destination_path else file_path
        )

        status = result["status"]

        log_file_event(
            event_type=event_type,
            file_name=file_name,
            source_path=file_path,
            destination_path=destination_path,
            file_hash=file_hash,
            user_name=getpass.getuser(),
            process_name=None,
            status=status
        )

        if event_type == "CREATED" and file_hash:
            if not get_latest_integrity_record(observed_path):
                save_integrity_record(observed_path, file_hash)

        elif event_type == "MODIFIED":
            if get_latest_integrity_record(observed_path):
                verify_integrity(observed_path)

        elif event_type == "MOVED" and file_hash:
            if not get_latest_integrity_record(observed_path):
                save_integrity_record(observed_path, file_hash)

        print("\n[FILE EVENT DETECTED]")
        print("Event:", event_type)
        print("File:", file_name)
        print("Path:", observed_path)
        print("SHA-256:", file_hash)
        print("Security status:", status)

        if destination_path:
            print("Destination:", destination_path)

    def on_created(self, event):

        if not event.is_directory:
            self.process_file_event("CREATED", event.src_path)

    def on_modified(self, event):

        if not event.is_directory:
            self.process_file_event("MODIFIED", event.src_path)

    def on_deleted(self, event):

        if event.is_directory:
            return

        path = os.path.abspath(event.src_path)

        if self.is_duplicate_event("DELETED", path):
            print("[DUPLICATE EVENT SKIPPED] DELETED", path)
            return

        log_file_event(
            event_type="DELETED",
            file_name=os.path.basename(path),
            source_path=path,
            user_name=getpass.getuser(),
            status="DELETED"
        )

        if get_latest_integrity_record(path):
            log_alert(
                "MONITORED_FILE_DELETED",
                "A file with a recorded integrity baseline was deleted.",
                "HIGH",
                path
            )

        print("\n[FILE DELETED]")
        print("Path:", path)

    def on_moved(self, event):

        if event.is_directory:
            return

        self.process_file_event(
            "MOVED",
            event.src_path,
            event.dest_path
        )


def start_monitoring():

    initialize_database()

    policy = load_policy()
    directories = policy.get("monitored_directories", [])

    if not directories:
        print("No monitored directories configured.")
        return

    observer = Observer()
    handler = SecureFileHandler()

    for directory in directories:

        directory = os.path.abspath(
            os.path.expanduser(directory)
        )

        if not os.path.isdir(directory):
            print("Directory does not exist:", directory)
            continue

        observer.schedule(
            handler,
            directory,
            recursive=True
        )

        print("[MONITORING ACTIVE]", directory)

    if not observer.emitters:
        print("No valid directories to monitor.")
        return

    observer.start()

    print("\nSecure File Transfer Monitoring is running.")
    print("Press CTRL+C to stop monitoring.")

    try:
        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        print("\nStopping file monitoring...")
        observer.stop()

    observer.join()
    print("Monitoring stopped.")


if __name__ == "__main__":
    start_monitoring()
