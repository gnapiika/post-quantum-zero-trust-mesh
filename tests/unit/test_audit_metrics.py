
import json

import pytest

from monitoring.audit_metrics import update_audit_metrics


def test_audit_metrics_count_decisions(tmp_path):
    log = tmp_path / "events.jsonl"

    events = [
        {"user": "alice", "decision": "ALLOW"},
        {"user": "bob", "decision": "DENY"},
        {"user": "bob", "decision": "DENY"},
        {"user": "bob", "decision": "DENY"},
    ]

    log.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    counts = update_audit_metrics(log, threshold=3)

    assert counts["ALLOW"] == 1
    assert counts["DENY"] == 3


def test_missing_audit_log_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        update_audit_metrics(tmp_path / "missing.jsonl")
