
import time
import wmi
import getpass

from database import initialize_database, log_file_event, log_alert


def get_usb_devices():
    c = wmi.WMI()

    devices = {}

    for device in c.Win32_DiskDrive():
        if device.InterfaceType == "USB":

            device_id = device.DeviceID or "Unknown"
            model = device.Model or "Unknown USB Device"

            devices[device_id] = model

    return devices


def monitor_usb():

    initialize_database()

    print("\n=== USB DEVICE MONITORING ===")
    print("Monitoring USB connections...")
    print("Press CTRL+C to stop.\n")

    previous_devices = get_usb_devices()

    for device_id, model in previous_devices.items():
        print("[USB ALREADY CONNECTED]", model)

    try:
        while True:

            current_devices = get_usb_devices()

            # Detect newly connected USB devices
            for device_id, model in current_devices.items():

                if device_id not in previous_devices:

                    print("\n[USB CONNECTED]")
                    print("Device:", model)

                    log_file_event(
                        event_type="USB_CONNECTED",
                        file_name=model,
                        source_path=device_id,
                        user_name=getpass.getuser(),
                        status="DETECTED"
                    )

                    log_alert(
                        "USB_DEVICE_CONNECTED",
                        f"USB device connected: {model}",
                        "MEDIUM",
                        device_id
                    )

            # Detect disconnected USB devices
            for device_id, model in previous_devices.items():

                if device_id not in current_devices:

                    print("\n[USB DISCONNECTED]")
                    print("Device:", model)

                    log_file_event(
                        event_type="USB_DISCONNECTED",
                        file_name=model,
                        source_path=device_id,
                        user_name=getpass.getuser(),
                        status="DETECTED"
                    )

                    log_alert(
                        "USB_DEVICE_DISCONNECTED",
                        f"USB device disconnected: {model}",
                        "MEDIUM",
                        device_id
                    )

            previous_devices = current_devices

            time.sleep(3)

    except KeyboardInterrupt:
        print("\nUSB monitoring stopped.")


if __name__ == "__main__":
    monitor_usb()
