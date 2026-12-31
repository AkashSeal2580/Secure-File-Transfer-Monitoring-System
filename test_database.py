from database import initialize_database, get_file_events, get_security_alerts

initialize_database()

print("\n=== FILE EVENT RECORDS ===")

for event in get_file_events():
    print(event)

print("\n=== SECURITY ALERTS ===")

for alert in get_security_alerts():
    print(alert)