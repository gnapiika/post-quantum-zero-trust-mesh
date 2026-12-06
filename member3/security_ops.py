
import argparse
import json

from member3.audit_analyzer import analyze_audit_log
from member3.security_report import generate_security_report
from member3.security_alerts import detect_suspicious_activity
from member3.alert_exporter import export_alerts


def main():
    parser = argparse.ArgumentParser(
        description="Member 3 Security Operations CLI"
    )

    parser.add_argument(
        "command",
        choices=["audit", "report", "alerts", "export"],
        help="Security operation to execute",
    )

    args = parser.parse_args()

    if args.command == "audit":
        result = analyze_audit_log()
        result["users"] = dict(result["users"])
        result["services"] = dict(result["services"])
        result["actions"] = dict(result["actions"])

    elif args.command == "report":
        result = generate_security_report()

    elif args.command == "alerts":
        result = detect_suspicious_activity()

    else:
        result = export_alerts()

    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
