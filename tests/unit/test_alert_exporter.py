
import json

from member3.alert_exporter import export_alerts


def test_export_creates_json_report(tmp_path, monkeypatch):
    alerts = [
        {
            "type": "REPEATED_ACCESS_DENIAL",
            "user": "guest1",
            "denied_attempts": 5,
            "severity": "HIGH",
        }
    ]

    monkeypatch.setattr(
        "member3.alert_exporter.detect_suspicious_activity",
        lambda: alerts,
    )

    output = tmp_path / "reports" / "alerts.json"

    report = export_alerts(output)

    assert report["alert_count"] == 1
    assert report["alerts"] == alerts
    assert output.exists()

    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved["alert_count"] == 1


def test_export_empty_alerts(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "member3.alert_exporter.detect_suspicious_activity",
        lambda: [],
    )

    output = tmp_path / "empty.json"
    report = export_alerts(output)

    assert report["alert_count"] == 0
    assert report["alerts"] == []
