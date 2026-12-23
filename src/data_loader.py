
from pathlib import Path
import pandas as pd


REQUIRED_COLUMNS = [
    "id",
    "timestamp",
    "session_id",
    "ip",
    "port",
    "event_type",
    "message",
    "command",
    "level"
]


def load_events(file_path):

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {file_path}"
        )

    # Load CSV without mixed-type inference warnings
    events = pd.read_csv(
        file_path,
        low_memory=False
    )

    # Check required columns
    missing_columns = set(REQUIRED_COLUMNS) - set(events.columns)

    if missing_columns:
        raise ValueError(
            f"Missing columns: {missing_columns}"
        )

    # Convert timestamps
    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce"
    )

    return events


def get_dataset_summary(events):

    return {
        "total_events": len(events),
        "unique_ips": events["ip"].nunique(),
        "unique_sessions": events["session_id"].nunique(),
        "event_types": events["event_type"].value_counts().to_dict(),
        "levels": events["level"].value_counts().to_dict()
    }
