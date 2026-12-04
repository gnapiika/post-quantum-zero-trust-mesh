
import json

from member3.audit_analyzer import analyze_audit_log


def test_audit_event_counts(tmp_path):
    log = tmp_path / "events.jsonl"

    events = [
        {
            "user": "developer1",
            "action": "read",
            "service": "payment",
            "decision": "ALLOW",
        },
        {
            "user": "guest1",
            "action": "delete",
            "service": "payment",
            "decision": "DENY",
        },
    ]

    log.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    result = analyze_audit_log(log)

    assert result["total_events"] == 2
    assert result["allowed"] == 1
    assert result["denied"] == 1


def test_empty_audit_log(tmp_path):
    log = tmp_path / "empty.jsonl"
    log.write_text("", encoding="utf-8")

    result = analyze_audit_log(log)

    assert result["total_events"] == 0
    assert result["allowed"] == 0
    assert result["denied"] == 0


def test_missing_audit_log(tmp_path):
    log = tmp_path / "missing.jsonl"

    try:
        analyze_audit_log(log)
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        pass
