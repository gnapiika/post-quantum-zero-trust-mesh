
import json
from collections import Counter
from pathlib import Path

AUDIT_LOG = (
    Path(__file__).resolve().parent.parent
    / "monitoring"
    / "logs"
    / "security_events.jsonl"
)


def analyze_audit_log(log_path=AUDIT_LOG):
    summary = {
        "total_events": 0,
        "allowed": 0,
        "denied": 0,
        "users": Counter(),
        "services": Counter(),
        "actions": Counter(),
    }

    log_path = Path(log_path)

    if not log_path.exists():
        raise FileNotFoundError(f"Audit log not found: {log_path}")

    with log_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                )

            decision = event.get("decision", "").upper()

            summary["total_events"] += 1

            if decision == "ALLOW":
                summary["allowed"] += 1
            elif decision == "DENY":
                summary["denied"] += 1

            summary["users"][event.get("user", "unknown")] += 1
            summary["services"][event.get("service", "unknown")] += 1
            summary["actions"][event.get("action", "unknown")] += 1

    return summary


def print_report(summary):
    print("\n=== SECURITY AUDIT SUMMARY ===")
    print(f"Total events: {summary['total_events']}")
    print(f"Allowed requests: {summary['allowed']}")
    print(f"Denied requests: {summary['denied']}")

    print("\nEvents by user:")
    for user, count in summary["users"].most_common():
        print(f"  {user}: {count}")

    print("\nEvents by service:")
    for service, count in summary["services"].most_common():
        print(f"  {service}: {count}")

    print("\nEvents by action:")
    for action, count in summary["actions"].most_common():
        print(f"  {action}: {count}")


if __name__ == "__main__":
    print_report(analyze_audit_log())
