
import json

from member3.security_alerts import detect_suspicious_activity


def create_log(tmp_path, events):
    log = tmp_path / "security_events.jsonl"
    log.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )
    return log


def test_detects_repeated_denials(tmp_path):
    events = [
        {"user": "guest1", "decision": "DENY"},
        {"user": "guest1", "decision": "DENY"},
        {"user": "guest1", "decision": "DENY"},
    ]

    log = create_log(tmp_path, events)
    alerts = detect_suspicious_activity(log, threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["user"] == "guest1"
    assert alerts[0]["denied_attempts"] == 3
    assert alerts[0]["severity"] == "HIGH"


def test_ignores_denials_below_threshold(tmp_path):
    events = [
        {"user": "guest1", "decision": "DENY"},
        {"user": "guest1", "decision": "DENY"},
    ]

    log = create_log(tmp_path, events)
    alerts = detect_suspicious_activity(log, threshold=3)

    assert alerts == []


def test_ignores_allowed_requests(tmp_path):
    events = [
        {"user": "developer1", "decision": "ALLOW"},
        {"user": "developer1", "decision": "ALLOW"},
        {"user": "developer1", "decision": "ALLOW"},
    ]

    log = create_log(tmp_path, events)
    alerts = detect_suspicious_activity(log, threshold=3)

    assert alerts == []


def test_empty_log_returns_no_alerts(tmp_path):
    log = create_log(tmp_path, [])

    alerts = detect_suspicious_activity(log)

    assert alerts == []
