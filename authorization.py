
import json
import os

from database import initialize_database, log_alert


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

POLICY_PATH = os.path.join(
    BASE_DIR,
    "config",
    "security_policy.json"
)


def load_policy():
    with open(POLICY_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def normalize_path(path):
    return os.path.normcase(
        os.path.abspath(path)
    )


def is_inside_directory(path, directory):
    try:
        return os.path.commonpath([
            normalize_path(path),
            normalize_path(directory)
        ]) == normalize_path(directory)

    except ValueError:
        return False


def is_sensitive_file(file_path, policy):
    extension = os.path.splitext(file_path)[1].lower()

    return extension in [
        ext.lower()
        for ext in policy["sensitive_extensions"]
    ]


def check_authorization(source_path, destination_path):

    policy = load_policy()

    source_path = normalize_path(source_path)
    destination_path = normalize_path(destination_path)

    sensitive = is_sensitive_file(source_path, policy)

    restricted = any(
        is_inside_directory(destination_path, folder)
        for folder in policy["restricted_directories"]
    )

    allowed = any(
        is_inside_directory(destination_path, folder)
        for folder in policy["allowed_directories"]
    )

    if restricted:
        result = "UNAUTHORIZED"
        severity = "HIGH"
        message = "File movement to restricted directory detected."

    elif sensitive and not allowed:
        result = "SUSPICIOUS"
        severity = "HIGH"
        message = "Sensitive file moved to an unapproved destination."

    else:
        result = "AUTHORIZED"
        severity = "LOW"
        message = "File movement passed configured policy checks."

    if result != "AUTHORIZED":
        log_alert(
            "UNAUTHORIZED_FILE_MOVEMENT",
            message,
            severity,
            source_path
        )

    return {
        "status": result,
        "sensitive": sensitive,
        "source": source_path,
        "destination": destination_path,
        "message": message
    }


if __name__ == "__main__":

    initialize_database()

    print("\n=== FILE AUTHORIZATION SYSTEM ===")

    source = input("Enter source file path: ").strip().strip('"')

    destination = input("Enter destination path: ").strip().strip('"')

    if not os.path.isfile(source):
        print("Source file does not exist.")

    else:
        result = check_authorization(source, destination)

        print("\nSecurity Analysis:")
        for key, value in result.items():
            print(f"{key}: {value}")
