
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import requests
from flask import Flask, Response, jsonify, request
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

from monitoring.audit_metrics import update_audit_metrics


AUTHORIZATION_REQUESTS = Counter(
    "member3_authorization_requests_total",
    "Total number of authorization decisions made by Member 3",
    ["decision"],
)


def create_app(test_config=None):
    app = Flask(__name__)

    app.config.from_mapping(
        OPA_URL=os.getenv("OPA_URL", "http://127.0.0.1:8181"),
        AUDIT_LOG_PATH=os.getenv(
            "AUDIT_LOG_PATH",
            "monitoring/logs/security_events.jsonl",
        ),
        REQUEST_TIMEOUT=5,
        ALERT_THRESHOLD=3,
    )

    if test_config:
        app.config.update(test_config)

    def write_audit_event(event):
        log_path = Path(app.config["AUDIT_LOG_PATH"])
        log_path.parent.mkdir(parents=True, exist_ok=True)

        event["timestamp"] = datetime.now(timezone.utc).isoformat()

        with log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event) + "\n")

    @app.get("/health")
    def health():
        return jsonify({
            "status": "healthy",
            "service": "member3-authorization-api",
        }), 200

    @app.get("/metrics")
    def metrics():
        try:
            update_audit_metrics(
                app.config["AUDIT_LOG_PATH"],
                threshold=app.config["ALERT_THRESHOLD"],
            )
        except (OSError, ValueError):
            app.logger.exception("Unable to refresh audit metrics")

        return Response(
            generate_latest(),
            mimetype=CONTENT_TYPE_LATEST,
        )

    @app.post("/authorize")
    def authorize():
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "Request body must be a JSON object"
            }), 400

        subject = data.get("subject")
        action = data.get("action")
        resource = data.get("resource")

        if not isinstance(subject, dict):
            return jsonify({"error": "subject must be an object"}), 400

        if not isinstance(resource, dict):
            return jsonify({"error": "resource must be an object"}), 400

        role = subject.get("role")
        service = resource.get("service")

        if not isinstance(role, str) or not role.strip():
            return jsonify({"error": "subject.role is required"}), 400

        if not isinstance(action, str) or not action.strip():
            return jsonify({"error": "action is required"}), 400

        if not isinstance(service, str) or not service.strip():
            return jsonify({
                "error": "resource.service is required"
            }), 400

        policy_input = {
            "subject": {
                "role": role.strip().lower(),
                "user": str(subject.get("user", "unknown")),
            },
            "action": action.strip().lower(),
            "resource": {
                "service": service.strip().lower(),
            },
        }

        opa_url = (
            app.config["OPA_URL"].rstrip("/")
            + "/v1/data/zero_trust/authz/allow"
        )

        try:
            opa_response = requests.post(
                opa_url,
                json={"input": policy_input},
                timeout=app.config["REQUEST_TIMEOUT"],
            )
            opa_response.raise_for_status()
            opa_data = opa_response.json()

        except requests.RequestException:
            return jsonify({
                "error": "Policy engine unavailable",
                "decision": "ERROR",
            }), 503

        except ValueError:
            return jsonify({
                "error": "Invalid response from policy engine",
                "decision": "ERROR",
            }), 502

        result = opa_data.get("result", False)

        if not isinstance(result, bool):
            return jsonify({
                "error": "Policy engine returned an invalid decision",
                "decision": "ERROR",
            }), 502

        decision = "ALLOW" if result else "DENY"

        AUTHORIZATION_REQUESTS.labels(
            decision=decision
        ).inc()

        event = {
            "user": policy_input["subject"]["user"],
            "role": policy_input["subject"]["role"],
            "action": policy_input["action"],
            "service": policy_input["resource"]["service"],
            "decision": decision,
        }

        write_audit_event(event)

        status_code = 200 if result else 403

        return jsonify({
            "decision": decision,
            "subject": policy_input["subject"],
            "action": policy_input["action"],
            "resource": policy_input["resource"],
        }), status_code

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

