
import json

from member3.app import create_app


class MockOPAResponse:
    def __init__(self, result):
        self.result = result

    def raise_for_status(self):
        pass

    def json(self):
        return {"result": self.result}


def test_health_endpoint():
    app = create_app({"TESTING": True})
    client = app.test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_authorized_request(monkeypatch, tmp_path):
    audit_file = tmp_path / "events.jsonl"

    app = create_app({
        "TESTING": True,
        "AUDIT_LOG_PATH": str(audit_file),
    })

    def mock_post(*args, **kwargs):
        return MockOPAResponse(True)

    monkeypatch.setattr("member3.app.requests.post", mock_post)

    client = app.test_client()

    response = client.post("/authorize", json={
        "subject": {"user": "developer1", "role": "developer"},
        "action": "read",
        "resource": {"service": "payment"},
    })

    assert response.status_code == 200
    assert response.json["decision"] == "ALLOW"
    assert audit_file.exists()


def test_denied_request(monkeypatch, tmp_path):
    audit_file = tmp_path / "events.jsonl"

    app = create_app({
        "TESTING": True,
        "AUDIT_LOG_PATH": str(audit_file),
    })

    def mock_post(*args, **kwargs):
        return MockOPAResponse(False)

    monkeypatch.setattr("member3.app.requests.post", mock_post)

    client = app.test_client()

    response = client.post("/authorize", json={
        "subject": {"user": "guest1", "role": "guest"},
        "action": "delete",
        "resource": {"service": "payment"},
    })

    assert response.status_code == 403
    assert response.json["decision"] == "DENY"

    events = audit_file.read_text(encoding="utf-8").splitlines()
    event = json.loads(events[-1])

    assert event["decision"] == "DENY"
    assert event["user"] == "guest1"


def test_invalid_request():
    app = create_app({"TESTING": True})
    client = app.test_client()

    response = client.post("/authorize", json={
        "subject": {"role": "guest"},
        "action": "read",
    })

    assert response.status_code == 400

def test_metrics_endpoint():
    app = create_app({"TESTING": True})
    client = app.test_client()

    response = client.get("/metrics")

    assert response.status_code == 200
    assert "member3_authorization_requests_total" in response.get_data(
        as_text=True
    )
