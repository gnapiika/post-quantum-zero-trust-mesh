
from datetime import datetime, timezone
from member3.audit_analyzer import analyze_audit_log


def generate_security_report():
    summary = analyze_audit_log()

    total = summary["total_events"]
    denied = summary["denied"]

    denial_rate = (denied / total * 100) if total else 0

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_events": total,
        "allowed_requests": summary["allowed"],
        "denied_requests": denied,
        "denial_rate_percent": round(denial_rate, 2),
        "most_active_users": dict(summary["users"].most_common(5)),
        "most_targeted_services": dict(
            summary["services"].most_common(5)
        ),
    }

    return report


if __name__ == "__main__":
    import json

    report = generate_security_report()
    print(json.dumps(report, indent=4))
