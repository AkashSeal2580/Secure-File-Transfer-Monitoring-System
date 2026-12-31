
import hashlib
import os

from database import (
    initialize_database,
    save_integrity_record,
    get_latest_integrity_record,
    log_alert
)


def calculate_sha256(file_path):
    """Calculate the SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                sha256.update(chunk)

        return sha256.hexdigest()

    except (OSError, PermissionError) as error:
        print(f"Hash calculation failed: {error}")
        return None


def create_baseline(file_path):
    """Store the original SHA-256 hash."""

    if not os.path.isfile(file_path):
        print("Error: File does not exist.")
        return False

    file_hash = calculate_sha256(file_path)

    if not file_hash:
        return False

    save_integrity_record(
        os.path.abspath(file_path),
        file_hash
    )

    print("Original file hash saved successfully!")
    print("SHA-256:", file_hash)

    return True


def verify_integrity(file_path):
    """Compare the current hash with the saved baseline."""

    if not os.path.isfile(file_path):
        log_alert(
            "FILE_MISSING",
            "A monitored file is missing.",
            "HIGH",
            os.path.abspath(file_path)
        )

        print("WARNING: Monitored file is missing!")
        return False

    current_hash = calculate_sha256(file_path)

    if not current_hash:
        return False

    record = get_latest_integrity_record(
        os.path.abspath(file_path)
    )

    if not record:
        print("No original hash found. Create a baseline first.")
        return False

    original_hash = record["sha256_hash"]

    if current_hash == original_hash:
        print("INTEGRITY VERIFIED: File is unchanged.")
        return True

    log_alert(
        "INTEGRITY_VIOLATION",
        "SHA-256 hash mismatch detected!",
        "HIGH",
        os.path.abspath(file_path)
    )

    print("SECURITY ALERT: File modification detected!")
    print("Original SHA-256:", original_hash)
    print("Current SHA-256:", current_hash)

    return False


if __name__ == "__main__":
    initialize_database()

    print("\n=== FILE INTEGRITY MONITOR ===")
    file_path = input("Enter the file path: ").strip().strip('"')

    if not os.path.isfile(file_path):
        print("Invalid file path.")
    else:
        print("\n1. Create original hash baseline")
        print("2. Verify file integrity")

        choice = input("Select option: ").strip()

        if choice == "1":
            create_baseline(file_path)

        elif choice == "2":
            verify_integrity(file_path)

        else:
            print("Invalid selection.")
