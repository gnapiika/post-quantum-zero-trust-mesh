
import json
from datetime import datetime, timezone
from pathlib import Path

from member3.security_alerts import detect_suspicious_activity


def export_alerts(output_path="monitoring/reports/security_alerts.json"):
    alerts = detect_suspicious_activity()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "alert_count": len(alerts),
        "alerts": alerts,
    }

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8",
    )

    return report


if __name__ == "__main__":
    report = export_alerts()
    print(json.dumps(report, indent=4))
    print("\nAlert report exported successfully.")
