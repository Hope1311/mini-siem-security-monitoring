
import pandas as pd

from src.data_loader import load_events, get_dataset_summary
from src.detection import (
    detect_repeated_authentication,
    detect_suspicious_command_execution
)

DATASET_PATH = "data/ssh_honey_csv/ssh_attacks_full.csv"
ALERTS_PATH = "data/alerts.csv"


def prepare_alerts(alerts_001, alerts_002):
    """Combine detection results into a consistent alert format."""

    all_alerts = pd.concat(
        [alerts_001, alerts_002],
        ignore_index=True,
        sort=False
    )

    if all_alerts.empty:
        return all_alerts

    # Use the end of the detection window as the alert timestamp
    if "timestamp" not in all_alerts.columns:
        all_alerts["timestamp"] = pd.NaT

    all_alerts["timestamp"] = all_alerts["timestamp"].fillna(
        all_alerts.get("window_end", pd.Series(
            pd.NaT, index=all_alerts.index
        ))
    )

    # Create a readable description for each alert
    all_alerts["details"] = ""

    rule_001 = all_alerts["rule_id"] == "SSH-DET-001"
    rule_002 = all_alerts["rule_id"] == "SSH-DET-002"

    all_alerts.loc[rule_001, "details"] = (
        all_alerts.loc[rule_001, "login_events"].astype(int).astype(str)
        + " SSH login events within 10 minutes"
    )

    all_alerts.loc[rule_002, "details"] = (
        all_alerts.loc[rule_002, "matched_indicators"].fillna("")
    )

    # Put common fields first, while preserving technical details
    standard_columns = [
        "rule_id",
        "rule_name",
        "source_ip",
        "timestamp",
        "severity",
        "details"
    ]

    other_columns = [
        column for column in all_alerts.columns
        if column not in standard_columns
    ]

    return all_alerts[standard_columns + other_columns]


def main():
    print("===== MINI SIEM =====")

    # 1. Load dataset
    events = load_events(DATASET_PATH)
    summary = get_dataset_summary(events)

    print("\nDataset successfully loaded!")
    print("Total events:", summary["total_events"])
    print("Unique IPs:", summary["unique_ips"])
    print("Unique sessions:", summary["unique_sessions"])

    print("\nEvent types:")
    for event_type, count in summary["event_types"].items():
        print(f"{event_type}: {count}")

    # 2. Run detection rules
    print("\n===== SECURITY DETECTION =====")

    print("\n[SSH-DET-001] Repeated SSH Login Events")
    alerts_001 = detect_repeated_authentication(
        events,
        threshold=10,
        window_minutes=10
    )
    print("Alerts generated:", len(alerts_001))

    print("\n[SSH-DET-002] Suspicious Command Execution")
    alerts_002 = detect_suspicious_command_execution(events)
    print("Alerts generated:", len(alerts_002))

    # 3. Standardize and combine alerts
    all_alerts = prepare_alerts(alerts_001, alerts_002)

    print("\n===== DETECTION SUMMARY =====")
    print("SSH-DET-001 alerts:", len(alerts_001))
    print("SSH-DET-002 alerts:", len(alerts_002))
    print("Total alerts:", len(all_alerts))

    # 4. Display and save alerts
    if not all_alerts.empty:
        display_columns = [
            "rule_id",
            "rule_name",
            "source_ip",
            "timestamp",
            "severity",
            "details"
        ]

        print("\n===== GENERATED ALERTS =====")
        print(all_alerts[display_columns].to_string(index=False))

        all_alerts.to_csv(ALERTS_PATH, index=False)
        print(f"\nAlerts saved to {ALERTS_PATH}")

    else:
        print("\nNo suspicious activity detected.")


if __name__ == "__main__":
    main()
