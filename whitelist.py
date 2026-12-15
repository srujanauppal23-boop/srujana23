import json
import re
from pathlib import Path

trusted_networks = {}

TRUSTED_NETWORKS_FILE = Path(__file__).with_name("trusted_networks.json")


def _normalize_ssid(ssid):
    if not isinstance(ssid, str):
        raise ValueError("SSID is required.")

    ssid = ssid.strip()
    if not ssid:
        raise ValueError("SSID is required.")

    try:
        ssid_length = len(ssid.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise ValueError("SSID must contain valid UTF-8 text.") from error

    if ssid_length > 32:
        raise ValueError("SSID must be 32 UTF-8 bytes or fewer.")
    if any(ord(character) < 32 or ord(character) == 127 for character in ssid):
        raise ValueError("SSID cannot contain control characters.")

    return ssid


def _normalize_bssid(bssid):
    if not isinstance(bssid, str):
        raise ValueError("Enter a BSSID in 00:11:22:33:44:55 format.")

    bssid = bssid.strip().lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", bssid):
        raise ValueError("Enter a BSSID in 00:11:22:33:44:55 format.")

    return bssid


def _load_persisted_networks():
    if not TRUSTED_NETWORKS_FILE.exists():
        return None

    try:
        with TRUSTED_NETWORKS_FILE.open(encoding="utf-8") as file:
            saved_networks = json.load(file)
    except json.JSONDecodeError as error:
        raise ValueError("The trusted network store contains invalid JSON.") from error

    if not isinstance(saved_networks, dict):
        raise ValueError("The trusted network store must be a JSON object.")

    normalized_networks = {}
    for ssid, bssids in saved_networks.items():
        normalized_ssid = _normalize_ssid(ssid)
        if normalized_ssid in normalized_networks:
            raise ValueError("The trusted network store contains duplicate SSIDs.")
        if not isinstance(bssids, list):
            raise ValueError("Each trusted SSID must map to a list of BSSIDs.")

        normalized_bssids = [_normalize_bssid(bssid) for bssid in bssids]
        if len(normalized_bssids) != len(set(normalized_bssids)):
            raise ValueError("The trusted network store contains duplicate BSSIDs.")
        normalized_networks[normalized_ssid] = normalized_bssids

    return normalized_networks


_saved_networks = _load_persisted_networks()
if _saved_networks is not None:
    trusted_networks.clear()
    trusted_networks.update(_saved_networks)


def _save_trusted_networks():
    temporary_file = TRUSTED_NETWORKS_FILE.with_name(
        TRUSTED_NETWORKS_FILE.name + ".tmp"
    )
    try:
        with temporary_file.open("w", encoding="utf-8", newline="\n") as file:
            json.dump(trusted_networks, file, ensure_ascii=False, indent=2)
            file.write("\n")
        temporary_file.replace(TRUSTED_NETWORKS_FILE)
    finally:
        if temporary_file.exists():
            temporary_file.unlink()


def get_trusted_networks():
    return {
        ssid: list(bssids)
        for ssid, bssids in trusted_networks.items()
    }


def add_trusted_network(ssid, bssid):
    ssid = _normalize_ssid(ssid)
    bssid = _normalize_bssid(bssid)

    if bssid in trusted_networks.get(ssid, []):
        return False

    trusted_networks.setdefault(ssid, []).append(bssid)
    try:
        _save_trusted_networks()
    except OSError:
        trusted_networks[ssid].remove(bssid)
        if not trusted_networks[ssid]:
            del trusted_networks[ssid]
        raise

    return True


def remove_trusted_network(ssid, bssid):
    ssid = _normalize_ssid(ssid)
    bssid = _normalize_bssid(bssid)

    bssids = trusted_networks.get(ssid)
    if bssids is None or bssid not in bssids:
        return False

    index = bssids.index(bssid)
    bssids.pop(index)
    if not bssids:
        del trusted_networks[ssid]

    try:
        _save_trusted_networks()
    except OSError:
        trusted_networks.setdefault(ssid, []).insert(index, bssid)
        raise

    return True


def check_trusted_network(ssid, bssid):
    ssid = ssid.strip()
    bssid = bssid.strip().lower()

    if ssid in trusted_networks:

        trusted_bssids = [
            address.strip().lower()
            for address in trusted_networks[ssid]
        ]

        if bssid in trusted_bssids:
            return "TRUSTED"

        else:
            return "NEEDS REVIEW"

    else:
        return "UNKNOWN"