
from collections import Counter
from member3.audit_analyzer import AUDIT_LOG
import json


def detect_suspicious_activity(log_path=AUDIT_LOG, threshold=3):
    denied_users = Counter()
    alerts = []

    with open(log_path, "r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            event = json.loads(line)

            if event.get("decision", "").upper() == "DENY":
                denied_users[event.get("user", "unknown")] += 1

    for user, count in denied_users.items():
        if count >= threshold:
            alerts.append({
                "type": "REPEATED_ACCESS_DENIAL",
                "user": user,
                "denied_attempts": count,
                "severity": "HIGH",
                "message": (
                    f"User {user} has {count} denied access attempts"
                )
            })

    return alerts


if __name__ == "__main__":
    detected = detect_suspicious_activity()

    print("\n=== SECURITY ALERT MONITOR ===")

    if not detected:
        print("No suspicious activity detected.")
    else:
        for alert in detected:
            print(json.dumps(alert, indent=4))
