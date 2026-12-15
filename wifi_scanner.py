import csv
import math
import subprocess
from datetime import datetime
from pathlib import Path
from whitelist import check_trusted_network

SCAN_HISTORY_FILE = Path(__file__).with_name("scan_history.csv")


def scan_and_save_networks():
    print("WIFI ROGUE ACCESS POINT DETECTOR")
    print("--------------------------------")

    scan_command = ["netsh", "wlan", "show", "networks", "mode=bssid"]
    result = subprocess.run(
        scan_command,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if (result.returncode & 0xFFFFFFFF) == 0xC0000142:
        result = subprocess.run(
            scan_command,
            capture_output=True,
            text=True,
            errors="replace",
        )
    if result.returncode:
        raise subprocess.CalledProcessError(
            result.returncode,
            scan_command,
            output=result.stdout,
            stderr=result.stderr,
        )

    networks = []
    current_ssid = "Unknown"
    current_security = "Unknown"
    current_encryption = "Unknown"

    for line in result.stdout.splitlines():

        line = line.strip()

        if line.startswith("SSID ") and ":" in line:
            current_ssid = line.split(":", 1)[1].strip()
            current_security = "Unknown"
            current_encryption = "Unknown"

        elif line.startswith("Authentication") and ":" in line:
            current_security = line.split(":", 1)[1].strip()

        elif line.startswith("Encryption") and ":" in line:
            current_encryption = line.split(":", 1)[1].strip()

        elif line.startswith("BSSID ") and ":" in line:
            bssid = line.split(":", 1)[1].strip()

            networks.append({
                "SSID": current_ssid,
                "BSSID": bssid,
                "Signal": "Unknown",
                "Channel": "Unknown",
                "Security": current_security,
                "Encryption": current_encryption
            })

        elif line.startswith("Signal") and networks:
            networks[-1]["Signal"] = line.split(":", 1)[1].strip()

        elif line.startswith("Channel") and networks:
            networks[-1]["Channel"] = line.split(":", 1)[1].strip()

    print("\nDETECTED WIFI NETWORKS\n")

    for i, network in enumerate(networks, start=1):
        print("Network:", i)
        for key, value in network.items():
            print(key + ":", value)
        print("--------------------------")

    print("Total networks detected:", len(networks))

    # Save scan history
    history_columns = [
        "Date", "Time", "SSID", "BSSID",
        "Security", "Encryption", "Risk Score"
    ]
    file_exists = SCAN_HISTORY_FILE.is_file()

    if file_exists:
        try:
            with SCAN_HISTORY_FILE.open(
                newline="",
                encoding="utf-8-sig",
            ) as history_file:
                reader = csv.reader(history_file, strict=True)
                header = next(reader, None)
                if header != history_columns:
                    raise csv.Error(
                        "scan_history.csv has an unexpected header; "
                        "existing history was not changed."
                    )

                for row_number, row in enumerate(reader, start=2):
                    if len(row) != len(history_columns):
                        raise csv.Error(
                            f"scan_history.csv row {row_number} has an "
                            "unexpected number of columns; existing history "
                            "was not changed."
                        )
                    try:
                        risk_score = float(row[-1])
                    except ValueError as error:
                        raise csv.Error(
                            f"scan_history.csv row {row_number} has an "
                            "invalid Risk Score; existing history was not changed."
                        ) from error
                    if not math.isfinite(risk_score) or not 0 <= risk_score <= 100:
                        raise csv.Error(
                            f"scan_history.csv row {row_number} has a Risk Score "
                            "outside 0-100; existing history was not changed."
                        )
        except UnicodeError as error:
            raise csv.Error(
                "scan_history.csv is not valid UTF-8; existing history was "
                "not changed."
            ) from error

    with SCAN_HISTORY_FILE.open(
        "a",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.writer(file)

        if not file_exists:
            writer.writerow(history_columns)

        for network in networks:

            ssid = network["SSID"]
            bssid = network["BSSID"]
            security = network["Security"].upper()

            status = check_trusted_network(ssid, bssid)

            if status == "TRUSTED":
                risk = 0
            elif status == "NEEDS REVIEW":
                risk = 70
            else:
                risk = 50

            if security in ["OPEN", "WEP"]:
                risk += 20

            risk = min(risk, 100)

            now = datetime.now()

            writer.writerow([
                now.strftime("%Y-%m-%d"),
                now.strftime("%H:%M:%S"),
                ssid,
                bssid,
                security,
                network["Encryption"],
                risk
            ])

            print("\nWi-Fi:", ssid)
            print("Whitelist Status:", status)
            print("Risk Score:", risk, "/100")

            if risk >= 70:
                print("Risk Level: HIGH")
            elif risk >= 40:
                print("Risk Level: MEDIUM")
            else:
                print("Risk Level: LOW")

            print("--------------------------")

    return networks


if __name__ == "__main__":
    scan_and_save_networks()