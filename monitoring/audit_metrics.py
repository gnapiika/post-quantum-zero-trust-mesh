
import json
from collections import Counter
from pathlib import Path

from prometheus_client import Gauge


AUDIT_EVENTS = Gauge(
    "member3_audit_events_total",
    "Audit events currently recorded, grouped by decision",
    ["decision"],
)

SUSPICIOUS_USERS = Gauge(
    "member3_suspicious_users",
    "Number of users exceeding the repeated-denial threshold",
)

AUDIT_READ_ERRORS = Gauge(
    "member3_audit_log_read_errors",
    "Whether the audit log could be read successfully",
)


def update_audit_metrics(log_path, threshold=3):
    counts = Counter()
    denied_users = Counter()

    try:
        path = Path(log_path)

        if not path.exists():
            raise FileNotFoundError(path)

        with path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON at line {line_number}"
                    ) from exc

                decision = event.get("decision", "UNKNOWN").upper()
                counts[decision] += 1

                if decision == "DENY":
                    denied_users[event.get("user", "unknown")] += 1

        for decision in ("ALLOW", "DENY", "ERROR", "UNKNOWN"):
            AUDIT_EVENTS.labels(decision=decision).set(
                counts.get(decision, 0)
            )

        SUSPICIOUS_USERS.set(
            sum(count >= threshold for count in denied_users.values())
        )

        AUDIT_READ_ERRORS.set(0)

        return counts

    except (OSError, ValueError):
        AUDIT_READ_ERRORS.set(1)
        raise
