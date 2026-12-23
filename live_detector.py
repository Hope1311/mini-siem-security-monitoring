import json
import re
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
LOG_FILE = PROJECT_DIR / "data" / "live_syslog.log"
ALERT_FILE = PROJECT_DIR / "data" / "live_alerts.jsonl"

THRESHOLD = 5
WINDOW_SECONDS = 300

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for .*? from ([0-9a-fA-F:.]+) port"
)

attempts = defaultdict(deque)
alerted_ips = set()


def save_alert(ip, count, evidence, first_seen, last_seen):
    alert = {
        "alert_id": f"LIVE-{uuid.uuid4().hex[:8].upper()}",
        "rule_id": "LIVE-SSH-001",
        "rule_name": "Repeated Failed SSH Logins",
        "severity": "HIGH",
        "source_ip": ip,
        "failed_attempts": count,
        "threshold": THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        # Exact moment the threshold was crossed (local time, with UTC offset)
        "timestamp": datetime.now().astimezone().isoformat(),
        # First / last failed attempt that is part of this alert
        "first_seen": first_seen.astimezone().isoformat(),
        "last_seen": last_seen.astimezone().isoformat(),
        "description": (
            f"{count} failed SSH login attempts from {ip} "
            f"within {WINDOW_SECONDS // 60} minutes."
        ),
        "evidence": evidence,
    }

    with ALERT_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(alert) + "\n")

    print("\n[HIGH ALERT] Repeated Failed SSH Logins")
    print(json.dumps(alert, indent=2))


def process_line(line):
    match = FAILED_LOGIN_PATTERN.search(line)

    if not match:
        return

    ip = match.group(1)
    now = datetime.now(timezone.utc)

    history = attempts[ip]
    history.append((now, line.strip()))

    while history and (now - history[0][0]).total_seconds() > WINDOW_SECONDS:
        history.popleft()

    # Re-arm: once the IP drops back below the threshold, a later burst
    # from the same IP can raise a new alert. (Previously the check
    # "if not history" could never be true because the line just added
    # is always in the window, so each IP alerted only once until restart.)
    if len(history) < THRESHOLD:
        alerted_ips.discard(ip)

    if len(history) >= THRESHOLD and ip not in alerted_ips:
        evidence = [item[1] for item in history]
        save_alert(ip, len(history), evidence, history[0][0], history[-1][0])
        alerted_ips.add(ip)


def main():
    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not LOG_FILE.exists():
        print(f"Log file not found yet: {LOG_FILE}")
        print("Waiting for the receiver to create it (start live_receiver.py)...")
        while not LOG_FILE.exists():
            time.sleep(1)

    print("Mini SIEM Live Detector started.")
    print(f"Monitoring: {LOG_FILE}")
    print(f"Rule: {THRESHOLD} failed attempts in {WINDOW_SECONDS // 60} minutes.")
    print("Waiting for new SSH events...\n")

    with LOG_FILE.open("r", encoding="utf-8", errors="replace") as file:
        file.seek(0, 2)

        while True:
            line = file.readline()

            if line:
                process_line(line)
            else:
                time.sleep(0.5)


if __name__ == "__main__":
    main()
