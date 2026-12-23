
import re
import pandas as pd


def detect_repeated_authentication(
    events,
    threshold=10,
    window_minutes=10
):
    """
    SSH-DET-001:
    Detect repeated SSH login events from the same IP
    within a specified time window.
    """
    login_events = events[
        events["event_type"] == "SSH login"
    ].copy()

    login_events = login_events.dropna(
        subset=["ip", "timestamp"]
    )
    login_events = login_events.sort_values("timestamp")

    alerts = []

    for ip, group in login_events.groupby("ip"):
        timestamps = group["timestamp"].tolist()
        left = 0
        max_count = 0
        best_start = None
        best_end = None

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
                > pd.Timedelta(minutes=window_minutes)
            ):
                left += 1

            count = right - left + 1

            if count > max_count:
                max_count = count
                best_start = timestamps[left]
                best_end = timestamps[right]

        if max_count >= threshold:
            alerts.append({
                "rule_id": "SSH-DET-001",
                "rule_name": "Repeated SSH Login Events",
                "source_ip": ip,
                "login_events": max_count,
                "window_start": best_start,
                "window_end": best_end,
                "severity": "HIGH"
            })

    return pd.DataFrame(alerts)


def detect_suspicious_command_execution(events):
    """
    SSH-DET-002:
    Detect SSH commands combining:
    - A network download or connection mechanism
    - A temporary file location
    - An executable permission change
    - Execution of the temporary file

    This is a heuristic detection rule. It identifies
    suspicious behavior, not confirmed malware.
    """

    command_events = events[
        events["event_type"] == "exec_command"
    ].copy()

    alerts = []

    for _, event in command_events.iterrows():

        command = event.get("command", "")

        if not isinstance(command, str) or not command.strip():
            command = event.get("message", "")

        if not isinstance(command, str) or not command.strip():
            continue

        normalized_command = command.lower()

        # 1. Detect possible network download/connection
        network_pattern = (
            r"/dev/tcp/"
            r"|curl\s"
            r"|wget\s"
            r"|nc\s"
            r"|netcat\s"
        )

        has_network = bool(
            re.search(network_pattern, normalized_command)
        )

        # 2. Detect temporary file paths
        has_temp_path = bool(
            re.search(r"/(?:tmp|var/tmp)/", normalized_command)
        )

        # 3. Detect executable permission changes
        has_chmod = bool(
            re.search(r"chmod\s+(?:\+x|[0-7]*[1357][0-7]{2})", normalized_command)
        )

        # 4. Detect execution from a temporary directory
        executes_temp_file = bool(
            re.search(
                r"(?:^|[;&|]\s*|&&\s*|)\s*"
                r"(?:nohup\s+)?"
                r"(?:bash\s+-c\s+)?"
                r"/(?:tmp|var/tmp)/[^\s;&|]+",
                normalized_command
            )
        )

        if (
            has_network
            and has_temp_path
            and has_chmod
            and executes_temp_file
        ):
            indicators = [
                "Network connection/download",
                "Temporary file usage",
                "Executable permission change",
                "Temporary file execution"
            ]

            timestamp = event.get("timestamp", None)

            alerts.append({
                "rule_id": "SSH-DET-002",
                "rule_name": "Suspicious Command Execution",
                "source_ip": event.get("ip", "Unknown"),
                "timestamp": timestamp,
                "severity": "HIGH",
                "matched_indicators": ", ".join(indicators),
                "command_excerpt": command[:250]
            })

    return pd.DataFrame(alerts)
