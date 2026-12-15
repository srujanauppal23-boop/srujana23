import csv
import hashlib
import subprocess
import time

import altair as alt
import pandas as pd
import streamlit as st
from winotify import Notification

from wifi_scanner import SCAN_HISTORY_FILE, scan_and_save_networks
from whitelist import (
    add_trusted_network,
    check_trusted_network,
    get_trusted_networks,
    remove_trusted_network,
)


def _build_scan_notifications(scan_df):
    if scan_df.empty:
        return []

    networks = scan_df.dropna(subset=["SSID", "BSSID"]).copy()
    networks["SSID"] = networks["SSID"].astype("string").str.strip()
    networks["BSSID"] = networks["BSSID"].astype("string").str.strip()
    networks = networks[
        networks["SSID"].notna()
        & networks["SSID"].ne("")
        & networks["BSSID"].notna()
        & networks["BSSID"].ne("")
    ]

    bssids_by_ssid = {}
    for _, network in networks.iterrows():
        ssid = str(network["SSID"])
        bssids_by_ssid.setdefault(ssid, set()).add(
            str(network["BSSID"]).casefold()
        )
    duplicate_ssids = {
        ssid
        for ssid, bssids in bssids_by_ssid.items()
        if len(bssids) > 1
    }

    notifications = []
    for _, network in networks.iterrows():
        ssid = str(network["SSID"])
        bssid = str(network["BSSID"])
        security = str(network["Security"]).strip().upper()
        risk_level = str(network["Risk Level"])
        conditions = []

        if ssid in duplicate_ssids:
            conditions.append((
                "potential",
                "Another actual scanned access point has the same SSID and "
                "a different BSSID. This is a potential Evil Twin indicator, "
                "not proof of an attack.",
                "Verify the expected BSSID with the network owner or another "
                "trusted source before connecting."
            ))
        if security in {"OPEN", "WEP"}:
            conditions.append((
                "security",
                f"The reported security type is {security}, which is open or "
                "weakly secured.",
                "Prefer a verified network using modern security and avoid "
                "sending sensitive information over this connection."
            ))
        elif security in {"", "UNKNOWN", "N/A", "NOT AVAILABLE"}:
            conditions.append((
                "security",
                "The scan did not report a usable Wi-Fi security type.",
                "Verify the network security with its owner and avoid sending "
                "sensitive information until it is confirmed."
            ))

        for kind, reason, recommendation in conditions:
            notifications.append({
                "kind": kind,
                "SSID": ssid,
                "BSSID": bssid,
                "Risk Level": risk_level,
                "Reason": reason,
                "Recommended action": recommendation,
            })

    return notifications


def _access_point_fingerprints(scan_df):
    if scan_df.empty or not {"SSID", "BSSID"}.issubset(scan_df.columns):
        return set()

    networks = scan_df.dropna(subset=["SSID", "BSSID"])
    return {
        (
            str(network["SSID"]).strip().casefold(),
            str(network["BSSID"]).strip().casefold(),
        )
        for _, network in networks.iterrows()
        if str(network["SSID"]).strip() and str(network["BSSID"]).strip()
    }


def _access_point_statuses(scan_df):
    if scan_df.empty or not {"SSID", "BSSID"}.issubset(scan_df.columns):
        return {}

    states = {}
    for _, network in scan_df.dropna(subset=["SSID", "BSSID"]).iterrows():
        ssid = str(network["SSID"]).strip()
        bssid = str(network["BSSID"]).strip()
        if not ssid or not bssid:
            continue
        states[(ssid.casefold(), bssid.casefold())] = {
            "SSID": ssid,
            "BSSID": bssid,
            "Trust Status": str(network.get("Trust Status", "UNKNOWN")).upper(),
            "Security": str(network.get("Security", "UNKNOWN")).strip().upper(),
            "Encryption": str(network.get("Encryption", "UNKNOWN")).strip().upper(),
            "Risk Level": str(network.get("Risk Level", "UNKNOWN")).upper(),
        }
    return states


def _build_new_access_point_notifications(scan_df, previous_fingerprints):
    if previous_fingerprints is None:
        return []

    notifications = []
    for _, network in scan_df.iterrows():
        ssid = str(network["SSID"]).strip()
        bssid = str(network["BSSID"]).strip()
        fingerprint = (ssid.casefold(), bssid.casefold())
        if not ssid or not bssid or fingerprint in previous_fingerprints:
            continue

        trust_status = str(network["Trust Status"]).upper()
        if trust_status == "TRUSTED":
            trust_explanation = (
                "It matches an SSID/BSSID pair in the trusted network list."
            )
            recommendation = (
                "Confirm this is the expected network; its trusted-list match "
                "is a helpful check, not a guarantee of safety."
            )
        elif trust_status == "NEEDS REVIEW":
            trust_explanation = (
                "The SSID is trusted, but this BSSID is not saved for it."
            )
            recommendation = (
                "Verify this BSSID with the network owner before connecting."
            )
        else:
            trust_explanation = (
                "This SSID/BSSID pair is not in the trusted list; that alone "
                "does not mean it is malicious."
            )
            recommendation = (
                "Verify the network identity before connecting; add it to "
                "the trusted list only if confirmed legitimate."
            )

        notifications.append({
            "kind": "new_network",
            "SSID": ssid,
            "BSSID": bssid,
            "Risk Level": str(network["Risk Level"]),
            "Reason": (
                "This access point was not present in the previous monitoring "
                f"scan. {trust_explanation}"
            ),
            "Recommended action": recommendation,
        })

    return notifications


def _build_trust_status_change_notifications(scan_df, previous_statuses):
    if previous_statuses is None:
        return []

    notifications = []
    current_statuses = _access_point_statuses(scan_df)
    for fingerprint, network in current_statuses.items():
        previous = previous_statuses.get(fingerprint)
        if previous is None or previous["Trust Status"] == network["Trust Status"]:
            continue

        notifications.append({
            "kind": "trust_change",
            "SSID": network["SSID"],
            "BSSID": network["BSSID"],
            "Risk Level": network["Risk Level"],
            "Reason": (
                "Trusted-list status changed from "
                f"{previous['Trust Status']} to {network['Trust Status']}. "
                "A trust-status change alone does not mean the network is "
                "malicious."
            ),
            "Recommended action": (
                "Verify this SSID/BSSID pair with the network owner and "
                "review the trusted network list."
            ),
        })

    return notifications


def _build_clear_scan_summary(scan_df):
    return [
        {
            "SSID": str(network["SSID"]),
            "BSSID": str(network["BSSID"]),
            "Risk Level": str(network["Risk Level"]),
            "Reason": "No configured warning condition was found for this network.",
            "Recommended action": (
                "Continue to verify network identity; this result does not "
                "guarantee the network is safe."
            ),
        }
        for _, network in scan_df.iterrows()
    ]


def _build_simulation_demo_notification(scan_df, simulation_result):
    required_fields = {
        "genuine",
        "simulated_ssid",
        "simulated_bssid",
        "simulated_security",
        "simulated_encryption",
    }
    if (
        scan_df.empty
        or not isinstance(simulation_result, dict)
        or not required_fields.issubset(simulation_result)
    ):
        return None

    source_snapshot = simulation_result["genuine"]
    if not isinstance(source_snapshot, (tuple, list)) or len(source_snapshot) != 4:
        return None

    source_ssid, source_bssid, source_security, source_encryption = (
        str(value) for value in source_snapshot
    )
    source_rows = scan_df.loc[
        scan_df["SSID"].astype("string").str.strip().eq(source_ssid)
        & scan_df["BSSID"].astype("string").str.strip().str.casefold().eq(
            source_bssid.strip().casefold()
        )
    ]
    if source_rows.empty:
        return None

    source_network = source_rows.iloc[-1]
    if (
        str(source_network["Security"]) != source_security
        or str(source_network["Encryption"]) != source_encryption
    ):
        return None

    simulated_ssid = str(simulation_result["simulated_ssid"])
    simulated_bssid = str(simulation_result["simulated_bssid"])
    if (
        simulated_ssid != source_ssid
        or simulated_bssid.strip().casefold()
        == source_bssid.strip().casefold()
    ):
        return None

    return {
        "SSID": simulated_ssid,
        "BSSID": simulated_bssid,
        "Genuine SSID": source_ssid,
        "Genuine BSSID": source_bssid,
        "Risk Level": "SIMULATED (not scored as an actual network)",
        "Reason": (
            "Attacker Simulation Mode created a test duplicate with the "
            "same SSID and a different TEST BSSID from the genuine scanned "
            "access point."
        ),
        "Recommended action": (
            "Treat this as a demonstration only. Verify a real network's "
            "identity before connecting."
        ),
    }


def _send_windows_monitor_notifications(notification_report):
    previous_fingerprints = set(
        st.session_state.get("wifi_monitor_active_notification_fingerprints", set())
    )
    current_fingerprints = set()
    newly_notified_fingerprints = set()
    failures = []

    notifications_to_send = []
    for notification in notification_report["notifications"]:
        fingerprint = (
            "actual",
            notification["kind"],
            notification["SSID"].casefold(),
            notification["BSSID"].casefold(),
            notification["Risk Level"].casefold(),
            notification["Reason"],
        )
        current_fingerprints.add(fingerprint)
        if fingerprint not in previous_fingerprints:
            if notification["kind"] == "potential":
                title = "Potential Evil Twin Indicator"
            elif notification["kind"] == "new_network":
                title = "New Wi-Fi Access Point Observed"
            elif notification["kind"] == "trust_change":
                title = "Trusted Network Status Changed"
            else:
                title = "Wi-Fi Security Warning"
            message = (
                f"SSID: {notification['SSID']}\n"
                f"BSSID: {notification['BSSID']}\n"
                f"Risk: {notification['Risk Level']}\n"
                f"Reason: {notification['Reason']}\n"
                f"Action: {notification['Recommended action']}"
            )
            notifications_to_send.append((fingerprint, title, message))

    simulation_demo = notification_report["simulation_demo"]
    if simulation_demo is not None:
        fingerprint = (
            "demonstration",
            simulation_demo["SSID"].casefold(),
            simulation_demo["Genuine BSSID"].casefold(),
            simulation_demo["BSSID"].casefold(),
            simulation_demo["Risk Level"].casefold(),
            simulation_demo["Reason"],
        )
        current_fingerprints.add(fingerprint)
        if fingerprint not in previous_fingerprints:
            message = (
                f"SSID: {simulation_demo['SSID']}\n"
                f"Genuine BSSID: {simulation_demo['Genuine BSSID']}\n"
                f"TEST BSSID: {simulation_demo['BSSID']}\n"
                f"Risk: {simulation_demo['Risk Level']}\n"
                f"Reason: {simulation_demo['Reason']}\n"
                f"Action: {simulation_demo['Recommended action']}"
            )
            notifications_to_send.append((
                fingerprint,
                "DEMONSTRATION ONLY: Simulated Evil Twin",
                message
            ))

    for fingerprint, title, message in notifications_to_send:
        try:
            Notification(
                app_id="Wi-Fi Threat Monitor",
                title=title,
                msg=message
            ).show()
        except (OSError, subprocess.SubprocessError) as error:
            failures.append(f"{title}: {error}")
        else:
            newly_notified_fingerprints.add(fingerprint)

    st.session_state["wifi_monitor_active_notification_fingerprints"] = (
        previous_fingerprints.intersection(current_fingerprints)
        | newly_notified_fingerprints
    )
    return failures


st.set_page_config(
    page_title="Wi-Fi Threat Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("Wi-Fi threat monitoring", icon=":material/security:")
st.caption("Live wireless scans, trusted network monitoring, and rogue access point risk review")
automatic_scan_notifications_placeholder = st.empty()

file_path = SCAN_HISTORY_FILE

empty_scan_df = pd.DataFrame(
    columns=["SSID", "BSSID", "Risk Score", "Trust Status", "Risk Level"]
)
if "current_scan_df" not in st.session_state:
    st.session_state["current_scan_df"] = empty_scan_df.copy()

scan_completed = False
scan_result_count = 0
if "wifi_monitoring_enabled" not in st.session_state:
    st.session_state["wifi_monitoring_enabled"] = False
if "wifi_monitor_scan_pending" not in st.session_state:
    st.session_state["wifi_monitor_scan_pending"] = False

manual_scan_clicked = st.button(
    "Scan Wi-Fi Networks",
    type="primary",
    icon=":material/wifi_tethering:",
    key="manual_wifi_scan"
)

with st.container(border=True):
    st.subheader("Automatic Wi-Fi monitoring", icon=":material/wifi_tethering:")
    interval_column, start_column, stop_column = st.columns(
        [2, 1, 1],
        vertical_alignment="bottom"
    )
    monitor_interval_seconds = interval_column.selectbox(
        "Scan interval",
        [30, 60, 120, 300],
        index=1,
        format_func=lambda seconds: f"{seconds} seconds",
        key="wifi_monitor_interval_seconds"
    )
    monitoring_enabled = st.session_state["wifi_monitoring_enabled"]
    start_monitoring_clicked = start_column.button(
        "Start Monitoring",
        type="primary",
        disabled=monitoring_enabled,
        key="start_wifi_monitoring"
    )
    stop_monitoring_clicked = stop_column.button(
        "Stop Monitoring",
        disabled=not monitoring_enabled,
        key="stop_wifi_monitoring"
    )

    if start_monitoring_clicked:
        st.session_state["wifi_monitoring_enabled"] = True
        st.session_state["wifi_monitor_scan_pending"] = True
        st.session_state["wifi_monitor_last_scan_monotonic"] = None
        st.session_state["wifi_monitor_active_notification_fingerprints"] = set()
        previous_scan = st.session_state.get(
            "current_scan_df",
            pd.DataFrame()
        )
        st.session_state["wifi_monitor_known_access_points"] = (
            _access_point_fingerprints(previous_scan)
            if not previous_scan.empty
            else None
        )
        st.session_state["wifi_monitor_last_access_point_statuses"] = (
            _access_point_statuses(previous_scan)
            if not previous_scan.empty
            else None
        )
        st.session_state.pop("wifi_monitor_last_error", None)
    elif stop_monitoring_clicked:
        st.session_state["wifi_monitoring_enabled"] = False
        st.session_state["wifi_monitor_scan_pending"] = False
        st.session_state.pop("wifi_monitor_last_error", None)

    monitoring_enabled = st.session_state["wifi_monitoring_enabled"]
    if monitoring_enabled:
        st.success(
            f"Monitoring is active. Scanning every {monitor_interval_seconds} "
            "seconds while this dashboard session is open."
        )
        st.caption(
            "Windows desktop toasts are sent for new or changed warning "
            "conditions. Stop Monitoring to pause scans."
        )
    else:
        st.info("Monitoring is stopped. Use Start Monitoring to begin periodic scans.")

if manual_scan_clicked and st.session_state["wifi_monitoring_enabled"]:
    st.session_state["wifi_monitor_last_scan_monotonic"] = time.monotonic()

if st.session_state["wifi_monitoring_enabled"]:
    @st.fragment(run_every=f"{monitor_interval_seconds}s")
    def _scheduled_wifi_monitor_scan():
        if not st.session_state["wifi_monitoring_enabled"]:
            return
        if st.session_state["wifi_monitor_scan_pending"]:
            return

        last_scan = st.session_state.get("wifi_monitor_last_scan_monotonic")
        if (
            last_scan is None
            or time.monotonic() - last_scan >= monitor_interval_seconds
        ):
            st.session_state["wifi_monitor_scan_pending"] = True
            st.rerun(scope="app")

    _scheduled_wifi_monitor_scan()

monitor_scan_requested = (
    st.session_state["wifi_monitoring_enabled"]
    and st.session_state.pop("wifi_monitor_scan_pending", False)
)
if not st.session_state["wifi_monitoring_enabled"]:
    st.session_state["wifi_monitor_scan_pending"] = False

if manual_scan_clicked or monitor_scan_requested:
    try:
        networks = scan_and_save_networks()
    except (csv.Error, OSError, subprocess.SubprocessError) as error:
        message = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            if error.stderr:
                message = error.stderr.strip() or message
            elif (error.returncode & 0xFFFFFFFF) == 0xC0000142:
                message = (
                    "Windows netsh failed to initialize (0xC0000142) after "
                    "one retry. Restart WLAN AutoConfig or Windows and retry; "
                    "if the error continues, repair Windows WLAN components "
                    "or update the Wi-Fi driver."
                )
        if st.session_state["wifi_monitoring_enabled"]:
            st.session_state["wifi_monitor_last_scan_monotonic"] = time.monotonic()
            st.session_state["wifi_monitor_last_error"] = message
        else:
            st.error(f"Wi-Fi scan failed: {message}")
    else:
        scan_completed = True
        scan_result_count = len(networks)
        if st.session_state["wifi_monitoring_enabled"]:
            st.session_state["wifi_monitor_last_scan_monotonic"] = time.monotonic()
            st.session_state.pop("wifi_monitor_last_error", None)
        st.success(f"Wi-Fi scan completed. Found {len(networks)} access point(s).")
        if not networks:
            st.warning("No nearby Wi-Fi networks were detected.")
else:
    networks = []

st.subheader("Whitelist management", icon=":material/verified_user:")
whitelist_success_message = st.session_state.pop("whitelist_success_message", None)
if whitelist_success_message:
    st.success(whitelist_success_message)

with st.container(border=True):
    add_column, remove_column = st.columns(2, vertical_alignment="top")

    with add_column:
        with st.form("add_trusted_network_form", clear_on_submit=True, border=False):
            st.markdown("**Add a trusted network**")
            ssid_input = st.text_input("SSID", key="whitelist_ssid")
            bssid_input = st.text_input(
                "BSSID",
                placeholder="00:11:22:33:44:55",
                key="whitelist_bssid"
            )
            add_submitted = st.form_submit_button(
                "Add trusted network",
                type="primary",
                key="add_trusted_network_submit"
            )

        if add_submitted:
            try:
                added = add_trusted_network(ssid_input, bssid_input)
            except ValueError as error:
                st.error(f"Could not add trusted network: {error}")
            except OSError as error:
                st.error(f"Could not save the trusted network list: {error}")
            else:
                if added:
                    st.session_state["whitelist_success_message"] = (
                        f"Added {ssid_input.strip()} to trusted networks."
                    )
                    st.rerun()
                else:
                    st.error("That SSID and BSSID are already trusted.")

    with remove_column:
        st.markdown("**Remove a trusted network**")
        remove_entries = sorted(
            (ssid, bssid)
            for ssid, bssids in get_trusted_networks().items()
            for bssid in bssids
        )
        if remove_entries:
            for ssid, bssid in remove_entries:
                network_column, action_column = st.columns(
                    [3, 1],
                    vertical_alignment="center"
                )
                network_column.caption(ssid)
                network_column.text(bssid)
                remove_key = hashlib.sha256(
                    f"{ssid}\0{bssid}".encode("utf-8")
                ).hexdigest()
                if action_column.button(
                    "Remove",
                    key=f"remove_trusted_network_{remove_key}",
                    type="tertiary",
                    icon=":material/delete:"
                ):
                    try:
                        removed = remove_trusted_network(ssid, bssid)
                    except ValueError as error:
                        st.error(f"Could not remove trusted network: {error}")
                    except OSError as error:
                        st.error(f"Could not save the trusted network list: {error}")
                    else:
                        if removed:
                            st.session_state["whitelist_success_message"] = (
                                f"Removed {ssid} from trusted networks."
                            )
                            st.rerun()
                        else:
                            st.error("The selected network is no longer trusted.")
        else:
            st.caption("There are no trusted networks to remove.")

    trusted_rows = [
        {"SSID": ssid, "BSSID": bssid, "Trust Status": "TRUSTED"}
        for ssid, bssids in sorted(get_trusted_networks().items())
        for bssid in bssids
    ]
    st.subheader("Saved trusted networks", icon=":material/bookmark:")
    if trusted_rows:
        trusted_df = pd.DataFrame(trusted_rows)
        st.dataframe(
            trusted_df.style.map(
                lambda _: "background-color: #123c2f; color: #86efac; font-weight: 600",
                subset=["Trust Status"]
            ),
            hide_index=True,
            alt="Saved trusted Wi-Fi networks"
        )
    else:
        st.caption("No Wi-Fi networks are currently trusted.")


detected_trusted_container = st.container()
latest_statistics_container = st.container()

if file_path.exists():

    history_columns = [
        "Date", "Time", "SSID", "BSSID",
        "Security", "Encryption", "Risk Score"
    ]
    history_error = None
    try:
        df = pd.read_csv(file_path)
    except (
        OSError,
        UnicodeDecodeError,
        pd.errors.EmptyDataError,
        pd.errors.ParserError
    ) as error:
        df = pd.DataFrame(columns=history_columns)
        history_error = f"Could not read {file_path}: {error}"

    if history_error is None:
        missing_columns = sorted(set(history_columns).difference(df.columns))
        if missing_columns:
            history_error = (
                f"{file_path} is missing required columns: "
                f"{', '.join(missing_columns)}."
            )
        elif not df.empty:
            risk_scores = pd.to_numeric(df["Risk Score"], errors="coerce")
            invalid_scores = risk_scores.isna() | ~risk_scores.between(0, 100)
            if invalid_scores.any():
                history_error = (
                    f"{file_path} contains {int(invalid_scores.sum())} invalid "
                    "Risk Score value(s); scores must be numeric from 0 to 100."
                )
            else:
                df["Risk Score"] = risk_scores

    if history_error:
        st.session_state["current_scan_df"] = empty_scan_df.copy()
        st.error(history_error)

    elif not df.empty:

        df["Trust Status"] = df.apply(
            lambda row: check_trusted_network(
                str(row["SSID"]),
                str(row["BSSID"])
            ),
            axis=1
        )
        df["Risk Level"] = pd.cut(
            df["Risk Score"],
            bins=[-1, 39, 69, 100],
            labels=["LOW", "MEDIUM", "HIGH"]
        )
        if scan_completed:
            st.session_state["current_scan_df"] = (
                df.tail(scan_result_count).copy()
                if scan_result_count
                else df.iloc[0:0].copy()
            )
        current_scan_count = min(len(st.session_state["current_scan_df"]), len(df))
        current_scan_indices = (
            df.tail(current_scan_count).index
            if current_scan_count
            else pd.Index([])
        )

        network_label_colors = {
            "TRUSTED": "background-color: #123c2f; color: #86efac; font-weight: 600",
            "LOW": "background-color: #123c2f; color: #86efac; font-weight: 600",
            "NEEDS REVIEW": "background-color: #493016; color: #fdba74; font-weight: 600",
            "MEDIUM": "background-color: #493016; color: #fdba74; font-weight: 600",
            "UNKNOWN": "background-color: #4a2026; color: #fca5a5; font-weight: 600",
            "HIGH": "background-color: #4a2026; color: #fca5a5; font-weight: 600",
        }

        with st.container(border=True):
            st.markdown("**Search and filter networks**")
            filter_columns = st.columns(3, vertical_alignment="bottom")
            search_term = filter_columns[0].text_input(
                "Search Wi-Fi networks by SSID",
                type="search",
                key="ssid_search"
            )
            trust_filter = filter_columns[1].segmented_control(
                "Trust Status",
                ["All", "TRUSTED", "NEEDS REVIEW", "UNKNOWN"],
                default="All",
                wrap=True,
                key="trust_status_filter"
            )
            risk_filter = filter_columns[2].segmented_control(
                "Risk Level",
                ["All", "LOW", "MEDIUM", "HIGH"],
                default="All",
                wrap=True,
                key="risk_level_filter"
            )

        filtered_df = df.copy()
        if search_term:
            filtered_df = filtered_df[
                filtered_df["SSID"].astype("string").str.contains(
                    search_term,
                    case=False,
                    na=False,
                    regex=False
                )
            ]
        if trust_filter != "All":
            filtered_df = filtered_df[filtered_df["Trust Status"] == trust_filter]
        if risk_filter != "All":
            filtered_df = filtered_df[filtered_df["Risk Level"] == risk_filter]

        current_records = filtered_df.loc[
            filtered_df.index.isin(current_scan_indices)
        ]
        previous_records = filtered_df.loc[
            ~filtered_df.index.isin(current_scan_indices)
        ].sort_values(["Date", "Time"], ascending=False, kind="stable")
        record_columns = [
            "Date", "Time", "SSID", "BSSID", "Security", "Encryption",
            "Trust Status", "Risk Score", "Risk Level"
        ]

        with st.container(border=True):
            st.subheader("Current scan results", icon=":material/wifi_tethering:")
            network_details = current_records[record_columns]
            if not current_scan_count:
                if scan_completed and not scan_result_count:
                    st.info("No networks were detected in the latest scan.")
                else:
                    st.info("No current scan results. Run a Wi-Fi scan.")
            elif network_details.empty:
                st.info("No current scan records match the selected search and filters.")
            else:
                st.dataframe(
                    network_details.style.map(
                        lambda value: network_label_colors.get(str(value), ""),
                        subset=["Trust Status", "Risk Level"]
                    ),
                    hide_index=True,
                    alt="Current network scan results with trust and risk details"
                )

        show_previous_records = st.checkbox(
            "Show previous scan records",
            value=True,
            key="show_previous_scan_records"
        )
        if show_previous_records:
            with st.container(border=True):
                st.subheader("Previous Wi-Fi scan records", icon=":material/history:")
                if previous_records.empty:
                    st.info("No previous scan records match the selected search and filters.")
                else:
                    st.dataframe(
                        previous_records[record_columns].style.map(
                            lambda value: network_label_colors.get(str(value), ""),
                            subset=["Trust Status", "Risk Level"]
                        ),
                        hide_index=True,
                        alt="Previous Wi-Fi scan records, sorted newest first"
                    )

        st.subheader("Scan history overview", icon=":material/analytics:")
        with st.grid("auto", min_column_width=220, gap="medium"):
            st.metric("Total Scans", len(df), border=True, height="stretch")
            st.metric("Unique Networks", df["SSID"].nunique(), border=True, height="stretch")
            st.metric(
                "High Risk Records",
                len(df[df["Risk Score"] >= 70]),
                border=True,
                height="stretch"
            )

        risk_counts = (
            pd.cut(
                df["Risk Score"],
                bins=[-1, 39, 69, 100],
                labels=["Low", "Medium", "High"]
            )
            .value_counts()
            .reindex(["Low", "Medium", "High"], fill_value=0)
        )
        risk_chart_data = (
            risk_counts.rename_axis("Risk Level")
            .rename("Networks")
            .reset_index()
        )
        risk_chart = (
            alt.Chart(risk_chart_data)
            .mark_bar()
            .encode(
                x=alt.X("Risk Level:N", sort=["Low", "Medium", "High"], title=None),
                y=alt.Y("Networks:Q", title="Networks", scale=alt.Scale(domainMin=0)),
                color=alt.Color(
                    "Risk Level:N",
                    sort=["Low", "Medium", "High"],
                    legend=None
                ),
                tooltip=[
                    alt.Tooltip("Risk Level:N", title="Risk level"),
                    alt.Tooltip("Networks:Q", title="Networks", format=",")
                ]
            )
            .properties(height=280)
        )
        with st.container(border=True):
            st.subheader("Risk level distribution", icon=":material/bar_chart:")
            st.altair_chart(
                risk_chart,
                alt="Network records by risk level: low, medium, and high"
            )

    else:
        if scan_completed and not scan_result_count:
            st.session_state["current_scan_df"] = empty_scan_df.copy()
            with st.container(border=True):
                st.subheader("Current scan results", icon=":material/wifi_tethering:")
                st.info("No networks were detected in the latest scan.")
            st.info("No scan history records are available yet.")
        else:
            if scan_completed:
                st.session_state["current_scan_df"] = empty_scan_df.copy()
                st.error(
                    "The scan completed, but no records were available in "
                    "scan_history.csv."
                )
            else:
                st.warning("Scan history is empty. Run wifi_scanner.py first.")

else:
    if scan_completed:
        st.session_state["current_scan_df"] = empty_scan_df.copy()
    st.warning("scan_history.csv not found. Run wifi_scanner.py first.")

current_scan_df = st.session_state["current_scan_df"]
if not current_scan_df.empty:
    current_scan_df = current_scan_df.copy()
    current_scan_df["Trust Status"] = current_scan_df.apply(
        lambda row: check_trusted_network(
            str(row["SSID"]),
            str(row["BSSID"])
        ),
        axis=1
    )
    st.session_state["current_scan_df"] = current_scan_df

if scan_completed:
    notification_scan_id = (
        st.session_state.get("automatic_scan_notification_scan_id", 0) + 1
    )
    if scan_result_count and current_scan_df.empty:
        notification_report = {
            "scan_id": notification_scan_id,
            "network_count": scan_result_count,
            "analysis_unavailable": True,
            "notifications": [],
            "clear_summary": [],
            "simulation_demo": None,
            "desktop_notification_errors": [],
        }
    else:
        actual_notifications = _build_scan_notifications(current_scan_df)
        if st.session_state["wifi_monitoring_enabled"]:
            previous_access_points = st.session_state.get(
                "wifi_monitor_known_access_points"
            )
            previous_access_point_statuses = st.session_state.get(
                "wifi_monitor_last_access_point_statuses"
            )
            actual_notifications.extend(
                _build_new_access_point_notifications(
                    current_scan_df,
                    previous_access_points
                )
            )
            actual_notifications.extend(
                _build_trust_status_change_notifications(
                    current_scan_df,
                    previous_access_point_statuses
                )
            )
            st.session_state["wifi_monitor_known_access_points"] = (
                _access_point_fingerprints(current_scan_df)
            )
            st.session_state["wifi_monitor_last_access_point_statuses"] = (
                _access_point_statuses(current_scan_df)
            )
        notification_report = {
            "scan_id": notification_scan_id,
            "network_count": len(current_scan_df),
            "analysis_unavailable": False,
            "notifications": actual_notifications,
            "clear_summary": (
                _build_clear_scan_summary(current_scan_df)
                if not actual_notifications
                else []
            ),
            "simulation_demo": _build_simulation_demo_notification(
                current_scan_df,
                st.session_state.get("attacker_simulation_result")
            ),
            "desktop_notification_errors": [],
        }
    if st.session_state["wifi_monitoring_enabled"]:
        notification_report["desktop_notification_errors"] = (
            _send_windows_monitor_notifications(notification_report)
        )
    st.session_state["automatic_scan_notification_scan_id"] = (
        notification_scan_id
    )
    st.session_state["latest_scan_notification_report"] = notification_report

notification_report = st.session_state.get(
    "latest_scan_notification_report"
)
with automatic_scan_notifications_placeholder.container():
    if notification_report is None:
        st.caption("Automatic Wi-Fi threat notifications will appear here after a scan.")
    else:
        st.subheader("Automatic scan notifications", icon=":material/notifications:")
        st.caption(
            f"Latest successful scan #{notification_report['scan_id']} — "
            f"{notification_report['network_count']} actual access point(s)."
        )
        if (
            st.session_state.get("wifi_monitoring_enabled")
            and st.session_state.get("wifi_monitor_last_error")
        ):
            st.error(
                "Automatic Wi-Fi scan failed: "
                f"{st.session_state['wifi_monitor_last_error']}"
            )
        for toast_error in notification_report.get(
            "desktop_notification_errors",
            []
        ):
            st.error(f"Windows desktop notification failed: {toast_error}")
        if notification_report["analysis_unavailable"]:
            st.warning(
                "The scan completed, but its actual records were unavailable "
                "for notification analysis. Review the scan history error "
                "below and scan again."
            )
        elif notification_report["network_count"] == 0:
            st.info(
                "The latest scan found no access points; no network safety "
                "assessment is available."
            )
        elif notification_report["notifications"]:
            notification_titles = {
                "potential": "POTENTIAL EVIL TWIN DETECTED — ACTUAL SCAN INDICATOR",
                "new_network": "NEW WI-FI ACCESS POINT OBSERVED",
                "trust_change": "TRUSTED NETWORK STATUS CHANGED",
                "security": "WEAK SECURITY WARNING",
            }
            for notification in notification_report["notifications"]:
                message = (
                    f"**SSID:** `{notification['SSID']}`  \n"
                    f"**BSSID:** `{notification['BSSID']}`  \n"
                    f"**Risk level:** {notification['Risk Level']}  \n"
                    f"**Reason:** {notification['Reason']}  \n"
                    f"**Recommended action:** "
                    f"{notification['Recommended action']}"
                )
                title = notification_titles[notification["kind"]]
                if notification["kind"] == "potential":
                    st.error(f"**{title}**\n\n{message}")
                else:
                    st.warning(f"**{title}**\n\n{message}")
        else:
            st.success(
                "No configured warning conditions were found in actual scan "
                "results. This does not guarantee that any network is safe."
            )
            st.dataframe(
                pd.DataFrame(notification_report["clear_summary"]),
                hide_index=True,
                alt="Actual scanned networks with no configured warning condition"
            )

        simulation_demo = notification_report["simulation_demo"]
        if simulation_demo is not None:
            st.warning(
                "**DEMONSTRATION ONLY — SIMULATED EVIL TWIN ALERT**  \n"
                f"**SSID:** `{simulation_demo['SSID']}`  \n"
                f"**Genuine scanned BSSID:** "
                f"`{simulation_demo['Genuine BSSID']}`  \n"
                f"**Simulated TEST BSSID:** `{simulation_demo['BSSID']}`  \n"
                f"**Risk level:** {simulation_demo['Risk Level']}  \n"
                f"**Reason:** {simulation_demo['Reason']}  \n"
                f"**Recommended action:** "
                f"{simulation_demo['Recommended action']}  \n\n"
                "The TEST BSSID is separate from actual scan results. This "
                "demonstration does not mean that a real attacker was detected."
            )

with detected_trusted_container:
    st.subheader("Currently detected trusted networks", icon=":material/wifi:")
    detected_trusted_df = (
        current_scan_df.loc[
            current_scan_df["Trust Status"].eq("TRUSTED"),
            ["SSID", "BSSID", "Trust Status"]
        ]
        .sort_values(["SSID", "BSSID"], kind="stable")
        .copy()
    )
    if detected_trusted_df.empty:
        st.caption(
            "No saved trusted networks were detected in the latest scan."
        )
    else:
        st.dataframe(
            detected_trusted_df.style.map(
                lambda _: "background-color: #123c2f; color: #86efac; font-weight: 600",
                subset=["Trust Status"]
            ),
            hide_index=True,
            alt="Trusted networks detected in the latest Wi-Fi scan"
        )

stats = [
    ("Total Networks Detected", len(current_scan_df)),
    ("Unique Wi-Fi Networks", current_scan_df["SSID"].nunique()),
    ("Trusted Networks", current_scan_df["Trust Status"].eq("TRUSTED").sum()),
    ("Networks Needing Review", current_scan_df["Trust Status"].eq("NEEDS REVIEW").sum()),
    ("Unknown Networks", current_scan_df["Trust Status"].eq("UNKNOWN").sum()),
    ("High Risk Networks", current_scan_df["Risk Level"].eq("HIGH").sum()),
]

with latest_statistics_container:
    st.subheader("Latest scan statistics", icon=":material/query_stats:")
    if current_scan_df.empty:
        if scan_completed and not scan_result_count:
            st.caption("No networks were detected in the latest scan.")
        else:
            st.caption("Run a Wi-Fi scan to populate these statistics.")
    with st.grid("auto", min_column_width=200, gap="medium"):
        for label, value in stats:
            st.metric(label, int(value), border=True, height="stretch")

with st.container(border=True):
    st.subheader("Safe Evil Twin simulation", icon=":material/science:")
    st.caption(
        "Software-only demonstration. The simulated entry is never broadcast, "
        "saved to scan history, or added to trusted networks."
    )

    if current_scan_df.empty:
        st.info(
            "Run a Wi-Fi scan to load actual network information for this "
            "simulation."
        )
    elif not {"Security", "Encryption"}.issubset(current_scan_df.columns):
        st.info(
            "Complete security details are unavailable in the latest scan. "
            "Run a new Wi-Fi scan and try again."
        )
    else:
        actual_networks = current_scan_df.dropna(
            subset=["SSID", "BSSID"]
        ).copy()
        actual_networks["SSID"] = (
            actual_networks["SSID"].astype("string").str.strip()
        )
        actual_networks["BSSID"] = (
            actual_networks["BSSID"].astype("string").str.strip()
        )
        actual_networks = actual_networks[
            actual_networks["SSID"].notna()
            & actual_networks["SSID"].ne("")
            & actual_networks["BSSID"].notna()
            & actual_networks["BSSID"].ne("")
        ].drop_duplicates(subset=["SSID", "BSSID"], keep="last")

        if actual_networks.empty:
            st.info(
                "The latest scan has no networks with both an SSID and BSSID "
                "to use as the genuine access point."
            )
        else:
            actual_networks["Selection"] = actual_networks.apply(
                lambda row: f"{row['SSID']} ({row['BSSID']})",
                axis=1
            )
            selected_network = st.selectbox(
                "Genuine access point from the latest scan",
                actual_networks["Selection"].tolist(),
                key="evil_twin_simulation_genuine_network"
            )
            genuine_network = actual_networks.loc[
                actual_networks["Selection"].eq(selected_network)
            ].iloc[-1]

            genuine_ssid = str(genuine_network["SSID"])
            genuine_bssid = str(genuine_network["BSSID"])
            genuine_security = str(genuine_network["Security"])
            genuine_encryption = str(genuine_network["Encryption"])
            simulated_bssid = "02:00:00:00:00:01"
            if simulated_bssid == genuine_bssid.strip().lower():
                simulated_bssid = "02:00:00:00:00:02"

            security_profile = st.selectbox(
                "Simulated security profile",
                [
                    "Match genuine configuration",
                    "Different test configuration"
                ],
                key="evil_twin_simulation_security_profile"
            )
            if security_profile == "Match genuine configuration":
                simulated_security = genuine_security
                simulated_encryption = genuine_encryption
            elif genuine_security.strip().casefold() == "open":
                simulated_security = "WPA2-Personal (TEST ONLY)"
                simulated_encryption = "AES (TEST ONLY)"
            else:
                simulated_security = "Open (TEST ONLY)"
                simulated_encryption = "None (TEST ONLY)"

            genuine_column, simulated_column = st.columns(2)
            with genuine_column:
                st.markdown("**Genuine Wi-Fi — ACTUAL SCAN**")
                st.dataframe(
                    pd.DataFrame([
                        {"Field": "SSID", "Value": genuine_ssid},
                        {"Field": "BSSID", "Value": genuine_bssid},
                        {"Field": "Security", "Value": genuine_security},
                        {"Field": "Encryption", "Value": genuine_encryption},
                    ]),
                    hide_index=True,
                    alt="Genuine Wi-Fi information from the latest actual scan"
                )

            with simulated_column:
                st.markdown("**Duplicate Wi-Fi — SIMULATED, NOT TRANSMITTED**")
                st.dataframe(
                    pd.DataFrame([
                        {"Field": "SSID", "Value": genuine_ssid},
                        {
                            "Field": "BSSID (TEST ONLY)",
                            "Value": simulated_bssid
                        },
                        {
                            "Field": "Security (TEST ONLY)",
                            "Value": simulated_security
                        },
                        {
                            "Field": "Encryption (TEST ONLY)",
                            "Value": simulated_encryption
                        },
                    ]),
                    hide_index=True,
                    alt="Software-only simulated duplicate Wi-Fi information"
                )

            security_matches = (
                genuine_security.strip().casefold()
                == simulated_security.strip().casefold()
            )
            encryption_matches = (
                genuine_encryption.strip().casefold()
                == simulated_encryption.strip().casefold()
            )
            comparison_df = pd.DataFrame([
                {
                    "Comparison": "SSID",
                    "Genuine": genuine_ssid,
                    "Simulated": genuine_ssid,
                    "Result": "MATCH"
                },
                {
                    "Comparison": "BSSID",
                    "Genuine": genuine_bssid,
                    "Simulated": simulated_bssid,
                    "Result": "DIFFERENT (expected)"
                },
                {
                    "Comparison": "Security",
                    "Genuine": genuine_security,
                    "Simulated": simulated_security,
                    "Result": "MATCH" if security_matches else "DIFFERENT"
                },
                {
                    "Comparison": "Encryption",
                    "Genuine": genuine_encryption,
                    "Simulated": simulated_encryption,
                    "Result": "MATCH" if encryption_matches else "DIFFERENT"
                },
            ])
            st.markdown("**Simulation comparison**")
            st.dataframe(
                comparison_df,
                hide_index=True,
                alt="Comparison of actual scanned and simulated Wi-Fi details"
            )
            st.warning(
                f"SIMULATED SUSPICIOUS DUPLICATE: Both entries use SSID "
                f"{genuine_ssid!r}, but the test BSSID differs. This is a "
                "software-only scenario, not a real access point or a finding "
                "that an Evil Twin attack is present."
            )

with st.container(border=True):
    st.subheader("Attacker Simulation Mode", icon=":material/science:")
    st.caption(
        "Presentation-only software simulation. No wireless network is "
        "created or broadcast, and no devices, traffic, or credentials are "
        "affected or collected."
    )

    if current_scan_df.empty:
        st.info("Run a Wi-Fi scan to choose a genuine access point.")
    elif not {"SSID", "BSSID", "Security", "Encryption"}.issubset(
        current_scan_df.columns
    ):
        st.info(
            "The latest scan does not contain all required network details. "
            "Run a new Wi-Fi scan and try again."
        )
    else:
        attacker_networks = current_scan_df.dropna(
            subset=["SSID", "BSSID"]
        ).copy()
        attacker_networks["SSID"] = (
            attacker_networks["SSID"].astype("string").str.strip()
        )
        attacker_networks["BSSID"] = (
            attacker_networks["BSSID"].astype("string").str.strip()
        )
        attacker_networks = attacker_networks[
            attacker_networks["SSID"].notna()
            & attacker_networks["SSID"].ne("")
            & attacker_networks["BSSID"].notna()
            & attacker_networks["BSSID"].ne("")
        ].drop_duplicates(subset=["SSID", "BSSID"], keep="last")

        if attacker_networks.empty:
            st.info(
                "The latest scan has no networks with both an SSID and BSSID "
                "to use as the genuine access point."
            )
        else:
            attacker_networks["Selection"] = attacker_networks.apply(
                lambda row: f"{row['SSID']} ({row['BSSID']})",
                axis=1
            )
            selected_attacker_network = st.selectbox(
                "Select the genuine access point",
                attacker_networks["Selection"].tolist(),
                key="attacker_simulation_genuine_network"
            )
            genuine_attacker_network = attacker_networks.loc[
                attacker_networks["Selection"].eq(selected_attacker_network)
            ].iloc[-1]

            genuine_attacker_ssid = str(genuine_attacker_network["SSID"])
            genuine_attacker_bssid = str(genuine_attacker_network["BSSID"])
            genuine_attacker_security = str(genuine_attacker_network["Security"])
            genuine_attacker_encryption = str(
                genuine_attacker_network["Encryption"]
            )
            genuine_attacker_snapshot = (
                genuine_attacker_ssid,
                genuine_attacker_bssid,
                genuine_attacker_security,
                genuine_attacker_encryption,
            )

            st.markdown("**Selected genuine access point — ACTUAL SCAN**")
            st.dataframe(
                pd.DataFrame([
                    {"Field": "SSID", "Value": genuine_attacker_ssid},
                    {"Field": "BSSID", "Value": genuine_attacker_bssid},
                    {"Field": "Security", "Value": genuine_attacker_security},
                    {
                        "Field": "Encryption",
                        "Value": genuine_attacker_encryption
                    },
                ]),
                hide_index=True,
                alt="Selected genuine access point from the latest actual scan"
            )

            attacker_security_profile = st.selectbox(
                "Simulated security profile",
                [
                    "Match genuine configuration",
                    "Different test configuration"
                ],
                key="attacker_simulation_security_profile"
            )
            if attacker_security_profile == "Match genuine configuration":
                attacker_simulated_security = genuine_attacker_security
                attacker_simulated_encryption = genuine_attacker_encryption
            elif genuine_attacker_security.strip().casefold() == "open":
                attacker_simulated_security = "WPA2-Personal (TEST ONLY)"
                attacker_simulated_encryption = "AES (TEST ONLY)"
            else:
                attacker_simulated_security = "Open (TEST ONLY)"
                attacker_simulated_encryption = "None (TEST ONLY)"

            if st.button(
                "Simulate Evil Twin",
                type="primary",
                key="attacker_simulation_run"
            ):
                attacker_simulated_bssid = "02:00:00:00:00:01"
                if (
                    attacker_simulated_bssid
                    == genuine_attacker_bssid.strip().lower()
                ):
                    attacker_simulated_bssid = "02:00:00:00:00:02"

                st.session_state["attacker_simulation_result"] = {
                    "genuine": genuine_attacker_snapshot,
                    "security_profile": attacker_security_profile,
                    "simulated_ssid": genuine_attacker_ssid,
                    "simulated_bssid": attacker_simulated_bssid,
                    "simulated_security": attacker_simulated_security,
                    "simulated_encryption": attacker_simulated_encryption,
                }

            attacker_result = st.session_state.get(
                "attacker_simulation_result"
            )
            if attacker_result is None:
                st.info(
                    "Select a genuine network and security profile, then click "
                    "Simulate Evil Twin to create the software-only result."
                )
            elif (
                attacker_result["genuine"] != genuine_attacker_snapshot
                or attacker_result["security_profile"]
                != attacker_security_profile
            ):
                st.info(
                    "The selection or security profile changed. Click "
                    "Simulate Evil Twin again to update the result."
                )
            else:
                st.success(
                    "Simulation complete — test data only; nothing was "
                    "broadcast or saved."
                )
                st.markdown("**Attacker simulation result — SIMULATED ONLY**")
                genuine_result_column, simulated_result_column = st.columns(2)
                with genuine_result_column:
                    st.markdown("**Genuine access point — ACTUAL SCAN**")
                    st.dataframe(
                        pd.DataFrame([
                            {
                                "Field": "SSID",
                                "Value": genuine_attacker_ssid
                            },
                            {
                                "Field": "BSSID",
                                "Value": genuine_attacker_bssid
                            },
                            {
                                "Field": "Security",
                                "Value": genuine_attacker_security
                            },
                            {
                                "Field": "Encryption",
                                "Value": genuine_attacker_encryption
                            },
                        ]),
                        hide_index=True,
                        alt="Genuine access point in attacker simulation"
                    )

                with simulated_result_column:
                    st.markdown(
                        "**Simulated duplicate — TEST DATA, NOT TRANSMITTED**"
                    )
                    st.dataframe(
                        pd.DataFrame([
                            {
                                "Field": "SSID",
                                "Value": genuine_attacker_ssid
                            },
                            {
                                "Field": "TEST BSSID",
                                "Value": attacker_result["simulated_bssid"]
                            },
                            {
                                "Field": "Security (TEST ONLY)",
                                "Value": attacker_result["simulated_security"]
                            },
                            {
                                "Field": "Encryption (TEST ONLY)",
                                "Value": attacker_result["simulated_encryption"]
                            },
                        ]),
                        hide_index=True,
                        alt="Simulated Evil Twin access point; not transmitted"
                    )

                attacker_comparison = pd.DataFrame([
                    {
                        "Comparison": "SSID",
                        "Genuine": genuine_attacker_ssid,
                        "Simulated": genuine_attacker_ssid,
                        "Result": "MATCH"
                    },
                    {
                        "Comparison": "BSSID",
                        "Genuine": genuine_attacker_bssid,
                        "Simulated": attacker_result["simulated_bssid"],
                        "Result": "DIFFERENT (expected)"
                    },
                    {
                        "Comparison": "Security",
                        "Genuine": genuine_attacker_security,
                        "Simulated": attacker_result["simulated_security"],
                        "Result": (
                            "MATCH"
                            if genuine_attacker_security.strip().casefold()
                            == attacker_result["simulated_security"].strip().casefold()
                            else "DIFFERENT"
                        )
                    },
                    {
                        "Comparison": "Encryption",
                        "Genuine": genuine_attacker_encryption,
                        "Simulated": attacker_result["simulated_encryption"],
                        "Result": (
                            "MATCH"
                            if genuine_attacker_encryption.strip().casefold()
                            == attacker_result["simulated_encryption"].strip().casefold()
                            else "DIFFERENT"
                        )
                    },
                ])
                st.dataframe(
                    attacker_comparison,
                    hide_index=True,
                    alt="Comparison of actual and simulated access point details"
                )
                st.warning(
                    "SIMULATION STATUS: A duplicate with the same SSID and a "
                    "different TEST BSSID is shown for demonstration only. "
                    "It is not a real access point or a confirmed attack."
                )

with st.container(border=True):
    st.subheader("Defender Detection and Alert System", icon=":material/security:")
    st.caption(
        "Compares actual results from the latest scan with the in-session "
        "simulated duplicate. Simulated data is never treated as a real scan."
    )

    defender_result = st.session_state.get("attacker_simulation_result")
    defender_required_columns = {"SSID", "BSSID", "Security", "Encryption"}
    defender_required_result_fields = {
        "genuine",
        "simulated_ssid",
        "simulated_bssid",
        "simulated_security",
        "simulated_encryption",
    }

    if current_scan_df.empty:
        st.info("Run a Wi-Fi scan before checking for a simulated duplicate.")
    elif not defender_required_columns.issubset(current_scan_df.columns):
        st.info(
            "The latest scan does not contain all details required for "
            "defender comparison."
        )
    elif not isinstance(defender_result, dict) or not (
        defender_required_result_fields.issubset(defender_result)
    ):
        st.info(
            "Run Simulate Evil Twin in Attacker Simulation Mode to create "
            "test data for defender comparison."
        )
    else:
        source_snapshot = defender_result["genuine"]
        if not isinstance(source_snapshot, (tuple, list)) or len(source_snapshot) != 4:
            st.info(
                "The saved simulation is incomplete. Run Simulate Evil Twin "
                "again before defender comparison."
            )
        else:
            source_ssid, source_bssid, source_security, source_encryption = (
                str(value) for value in source_snapshot
            )
            latest_source_rows = current_scan_df.loc[
                current_scan_df["SSID"].astype("string").str.strip().eq(
                    source_ssid
                )
                & current_scan_df["BSSID"].astype("string").str.strip().str.casefold().eq(
                    source_bssid.strip().casefold()
                )
            ]

            if latest_source_rows.empty:
                st.info(
                    "The genuine network used for the simulation is not in "
                    "the latest scan. Run a new simulation using a current "
                    "scan result."
                )
            else:
                genuine_row = latest_source_rows.iloc[-1]
                genuine_ssid = str(genuine_row["SSID"]).strip()
                genuine_bssid = str(genuine_row["BSSID"]).strip()
                genuine_security = str(genuine_row["Security"])
                genuine_encryption = str(genuine_row["Encryption"])
                latest_snapshot = (
                    genuine_ssid,
                    genuine_bssid,
                    genuine_security,
                    genuine_encryption,
                )
                saved_snapshot = (
                    source_ssid,
                    source_bssid,
                    source_security,
                    source_encryption,
                )

                if (
                    latest_snapshot[0] != saved_snapshot[0]
                    or latest_snapshot[1].casefold()
                    != saved_snapshot[1].strip().casefold()
                    or latest_snapshot[2:] != saved_snapshot[2:]
                ):
                    st.info(
                        "The genuine network details changed since the "
                        "simulation was created. Run Simulate Evil Twin again "
                        "to refresh the comparison."
                    )
                else:
                    simulated_ssid = str(defender_result["simulated_ssid"])
                    simulated_bssid = str(defender_result["simulated_bssid"])
                    simulated_security = str(
                        defender_result["simulated_security"]
                    )
                    simulated_encryption = str(
                        defender_result["simulated_encryption"]
                    )
                    ssids_match = genuine_ssid == simulated_ssid
                    bssids_differ = (
                        genuine_bssid.strip().casefold()
                        != simulated_bssid.strip().casefold()
                    )

                    if ssids_match and bssids_differ:
                        st.error(
                            "POTENTIAL EVIL TWIN DETECTED — "
                            "SIMULATED SCENARIO"
                        )
                        st.write(
                            f"Reason: the genuine and simulated entries have "
                            f"the same SSID ({genuine_ssid!r}) but different "
                            f"BSSIDs ({genuine_bssid} vs. {simulated_bssid})."
                        )
                    else:
                        st.info(
                            "The simulated data does not meet the "
                            "same-SSID/different-BSSID alert condition."
                        )

                    genuine_defender_column, simulated_defender_column = (
                        st.columns(2)
                    )
                    with genuine_defender_column:
                        st.markdown("**Genuine access point — ACTUAL SCAN**")
                        st.dataframe(
                            pd.DataFrame([
                                {"Field": "SSID", "Value": genuine_ssid},
                                {"Field": "BSSID", "Value": genuine_bssid},
                                {
                                    "Field": "Security",
                                    "Value": genuine_security
                                },
                                {
                                    "Field": "Encryption",
                                    "Value": genuine_encryption
                                },
                            ]),
                            hide_index=True,
                            alt="Genuine access point from the latest Wi-Fi scan"
                        )

                    with simulated_defender_column:
                        st.markdown(
                            "**Suspicious access point — SIMULATED TEST DATA**"
                        )
                        st.dataframe(
                            pd.DataFrame([
                                {"Field": "SSID", "Value": simulated_ssid},
                                {
                                    "Field": "TEST BSSID",
                                    "Value": simulated_bssid
                                },
                                {
                                    "Field": "Security (TEST ONLY)",
                                    "Value": simulated_security
                                },
                                {
                                    "Field": "Encryption (TEST ONLY)",
                                    "Value": simulated_encryption
                                },
                            ]),
                            hide_index=True,
                            alt="Suspicious access point represented by simulation data"
                        )

                    st.warning(
                        "Before connecting, verify the network identity with "
                        "the network owner or another trusted source. This "
                        "simulated alert is not evidence that a real attacker "
                        "or rogue access point was detected."
                    )

with st.container(border=True):
    st.subheader("Victim Protection Mode", icon=":material/shield:")
    st.caption(
        "Educational, software-only check. No real Wi-Fi connection will be "
        "attempted."
    )

    victim_required_columns = {
        "SSID",
        "BSSID",
        "Security",
        "Encryption",
        "Risk Level",
    }
    if current_scan_df.empty:
        st.info("Run a Wi-Fi scan to select a network for safety checking.")
    elif not victim_required_columns.issubset(current_scan_df.columns):
        st.info(
            "The latest scan does not contain all network details required "
            "for Victim Protection Mode."
        )
    else:
        victim_networks = current_scan_df.dropna(
            subset=["SSID", "BSSID"]
        ).copy()
        victim_networks["SSID"] = (
            victim_networks["SSID"].astype("string").str.strip()
        )
        victim_networks["BSSID"] = (
            victim_networks["BSSID"].astype("string").str.strip()
        )
        victim_networks = victim_networks[
            victim_networks["SSID"].notna()
            & victim_networks["SSID"].ne("")
            & victim_networks["BSSID"].notna()
            & victim_networks["BSSID"].ne("")
        ].drop_duplicates(subset=["SSID", "BSSID"], keep="last")

        if victim_networks.empty:
            st.info(
                "The latest scan has no networks with both an SSID and BSSID "
                "to check."
            )
        else:
            victim_networks["Selection"] = victim_networks.apply(
                lambda row: f"{row['SSID']} ({row['BSSID']})",
                axis=1
            )
            selected_victim_network = st.selectbox(
                "Select a network from the latest actual scan",
                victim_networks["Selection"].tolist(),
                key="victim_protection_network"
            )
            victim_row = victim_networks.loc[
                victim_networks["Selection"].eq(selected_victim_network)
            ].iloc[-1]

            victim_ssid = str(victim_row["SSID"])
            victim_bssid = str(victim_row["BSSID"])
            victim_security = str(victim_row["Security"])
            victim_encryption = str(victim_row["Encryption"])
            victim_trust_status = check_trusted_network(
                victim_ssid,
                victim_bssid
            )
            victim_risk_level = str(victim_row["Risk Level"])
            if victim_risk_level.casefold() in {"nan", "<na>"}:
                victim_risk_level = "UNKNOWN"

            st.markdown("**Selected network — ACTUAL SCAN DATA**")
            st.dataframe(
                pd.DataFrame([
                    {"Field": "SSID", "Value": victim_ssid},
                    {"Field": "BSSID", "Value": victim_bssid},
                    {"Field": "Security", "Value": victim_security},
                    {"Field": "Encryption", "Value": victim_encryption},
                    {"Field": "Trust status", "Value": victim_trust_status},
                    {"Field": "Risk level", "Value": victim_risk_level},
                ]),
                hide_index=True,
                alt="Selected actual scanned network and its trust and risk status"
            )

            victim_network_snapshot = (
                victim_ssid,
                victim_bssid,
                victim_security,
                victim_encryption,
                victim_trust_status,
                victim_risk_level,
            )
            victim_scan_snapshot = tuple(sorted(
                (
                    str(row["SSID"]),
                    str(row["BSSID"]).casefold(),
                    str(row["Security"]),
                    str(row["Encryption"]),
                    str(row["Risk Level"]),
                )
                for _, row in victim_networks.iterrows()
            ))
            current_attacker_result = st.session_state.get(
                "attacker_simulation_result"
            )
            attacker_result_fields = {
                "genuine",
                "simulated_ssid",
                "simulated_bssid",
                "simulated_security",
                "simulated_encryption",
            }
            if (
                isinstance(current_attacker_result, dict)
                and attacker_result_fields.issubset(current_attacker_result)
                and isinstance(
                    current_attacker_result["genuine"],
                    (tuple, list)
                )
                and len(current_attacker_result["genuine"]) == 4
            ):
                victim_simulation_snapshot = (
                    tuple(
                        str(value)
                        for value in current_attacker_result["genuine"]
                    ),
                    str(current_attacker_result["simulated_ssid"]),
                    str(current_attacker_result["simulated_bssid"]),
                    str(current_attacker_result["simulated_security"]),
                    str(current_attacker_result["simulated_encryption"]),
                )
            else:
                victim_simulation_snapshot = None

            if st.button(
                "Check Network Safety",
                type="primary",
                key="victim_protection_check_button"
            ):
                same_ssid_actual_networks = victim_networks.loc[
                    victim_networks["SSID"].eq(victim_ssid)
                    & victim_networks["BSSID"].str.casefold().ne(
                        victim_bssid.casefold()
                    )
                ]
                actual_duplicate_records = [
                    {
                        "SSID": str(row["SSID"]),
                        "BSSID": str(row["BSSID"]),
                        "Security": str(row["Security"]),
                        "Encryption": str(row["Encryption"]),
                        "Source": "ACTUAL SCAN",
                    }
                    for _, row in same_ssid_actual_networks.iterrows()
                ]

                simulated_duplicate_record = None
                attacker_result = st.session_state.get(
                    "attacker_simulation_result"
                )
                attacker_result_fields = {
                    "genuine",
                    "simulated_ssid",
                    "simulated_bssid",
                    "simulated_security",
                    "simulated_encryption",
                }
                if (
                    isinstance(attacker_result, dict)
                    and attacker_result_fields.issubset(attacker_result)
                ):
                    source_snapshot = attacker_result["genuine"]
                    if (
                        isinstance(source_snapshot, (tuple, list))
                        and len(source_snapshot) == 4
                    ):
                        source_ssid, source_bssid, source_security, source_encryption = (
                            str(value) for value in source_snapshot
                        )
                        source_rows = victim_networks.loc[
                            victim_networks["SSID"].eq(source_ssid)
                            & victim_networks["BSSID"].str.casefold().eq(
                                source_bssid.strip().casefold()
                            )
                        ]
                        if not source_rows.empty:
                            source_row = source_rows.iloc[-1]
                            source_is_current = (
                                str(source_row["Security"]) == source_security
                                and str(source_row["Encryption"])
                                == source_encryption
                            )
                            simulated_ssid = str(
                                attacker_result["simulated_ssid"]
                            )
                            simulated_bssid = str(
                                attacker_result["simulated_bssid"]
                            )
                            if (
                                source_is_current
                                and simulated_ssid == victim_ssid
                                and simulated_bssid.strip().casefold()
                                != victim_bssid.casefold()
                            ):
                                simulated_duplicate_record = {
                                    "SSID": simulated_ssid,
                                    "BSSID": simulated_bssid,
                                    "Security": str(
                                        attacker_result["simulated_security"]
                                    ),
                                    "Encryption": str(
                                        attacker_result["simulated_encryption"]
                                    ),
                                    "Source": "SIMULATED TEST DATA",
                                }

                st.session_state["victim_protection_check"] = {
                    "network": victim_network_snapshot,
                    "scan": victim_scan_snapshot,
                    "simulation": victim_simulation_snapshot,
                    "actual_duplicates": actual_duplicate_records,
                    "simulated_duplicate": simulated_duplicate_record,
                    "decision": None,
                }

            victim_check = st.session_state.get("victim_protection_check")
            if (
                not isinstance(victim_check, dict)
                or victim_check.get("network") != victim_network_snapshot
                or victim_check.get("scan") != victim_scan_snapshot
                or victim_check.get("simulation")
                != victim_simulation_snapshot
            ):
                st.info(
                    "Click Check Network Safety to evaluate this selected "
                    "network against the latest scan and current simulation."
                )
            else:
                actual_duplicates = victim_check["actual_duplicates"]
                simulated_duplicate = victim_check["simulated_duplicate"]
                suspicious_duplicate_found = bool(actual_duplicates) or (
                    simulated_duplicate is not None
                )

                if suspicious_duplicate_found:
                    st.error(
                        "⚠️ POTENTIAL EVIL TWIN DETECTED!\n\n"
                        "This Wi-Fi has the same SSID as another network but "
                        "a different BSSID. Do not proceed without verifying "
                        "the network identity."
                    )
                    st.caption(
                        "This warning may include an in-session simulated "
                        "entry. It does not confirm that a real attacker exists."
                    )
                    if actual_duplicates:
                        st.write(
                            "Reason: the latest actual scan contains another "
                            "access point with this SSID and a different BSSID."
                        )
                        st.markdown(
                            "**Other matching networks — ACTUAL SCAN DATA**"
                        )
                        st.dataframe(
                            pd.DataFrame(actual_duplicates),
                            hide_index=True,
                            alt="Actual scanned access points with the same SSID and another BSSID"
                        )
                    if simulated_duplicate is not None:
                        st.write(
                            "Reason: Attacker Simulation Mode has an "
                            "in-session duplicate for this SSID with a "
                            "different TEST BSSID."
                        )
                        st.markdown(
                            "**Matching duplicate — SIMULATED TEST DATA**"
                        )
                        st.dataframe(
                            pd.DataFrame([simulated_duplicate]),
                            hide_index=True,
                            alt="In-session simulated duplicate, not a real access point"
                        )

                    cancel_column, continue_column = st.columns(2)
                    cancel_clicked = cancel_column.button(
                        "Cancel Connection",
                        key="victim_protection_cancel"
                    )
                    continue_clicked = continue_column.button(
                        "Continue in Simulation",
                        key="victim_protection_continue"
                    )
                    if cancel_clicked:
                        victim_check["decision"] = "cancelled"
                        st.session_state["victim_protection_check"] = victim_check
                    elif continue_clicked:
                        victim_check["decision"] = "continued"
                        st.session_state["victim_protection_check"] = victim_check

                    if victim_check["decision"] == "cancelled":
                        st.success(
                            "Connection cancelled. Your simulated victim "
                            "avoided the suspicious network."
                        )
                    elif victim_check["decision"] == "continued":
                        st.info(
                            "Simulation continued for education only. No real "
                            "connection was made. A matching SSID with a "
                            "different BSSID can be legitimate, but it can "
                            "also indicate an impersonating access point; "
                            "verify the network identity before connecting "
                            "outside this demonstration."
                        )
                else:
                    st.info(
                        f"No duplicate SSID with a different BSSID was found "
                        f"for this network in the latest scan or current "
                        f"simulation. Trust status: {victim_trust_status}. "
                        f"Risk level: {victim_risk_level}."
                    )
                    st.caption(
                        "No duplicate found does not guarantee that this "
                        "network is completely safe."
                    )
