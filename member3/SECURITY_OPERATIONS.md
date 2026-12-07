
# Member 3 - Security Operations

## Implemented Capabilities

- Policy-based authorization API using OPA.
- Security audit event analysis.
- Security decision summary reporting.
- Suspicious access detection based on repeated denials.
- Automated unit tests for audit analysis and alert detection.

## Suspicious Activity Detection

The security alert module identifies users with repeated denied access attempts.

Default threshold: 3 denied requests.

Alert severity: HIGH.

## Audit Analysis

The audit analyzer summarizes:
- Total security events.
- Allowed and denied requests.
- Events grouped by user.
- Events grouped by service.
- Events grouped by action.

## Security Reporting

The reporting module produces:
- Report generation timestamp.
- Total access decisions.
- Allowed and denied request totals.
- Denial rate.
- Most active users.
- Most targeted services.

## Validation

Run Member 3 tests:

```bash
PYTHONPATH="$PWD" python -m pytest tests/unit/ -v
```

Run the audit analyzer:

```bash
PYTHONPATH="$PWD" python -m member3.audit_analyzer
```

Run the security report:

```bash
PYTHONPATH="$PWD" python -m member3.security_report
```

Run suspicious activity detection:

```bash
PYTHONPATH="$PWD" python -m member3.security_alerts
```
## Prometheus Audit Metrics

The Member 3 authorization API exposes audit-derived Prometheus metrics
through the `/metrics` endpoint.

Implemented metrics:

- `member3_audit_events_total`: Recorded authorization decisions grouped by decision.
- `member3_suspicious_users`: Number of users exceeding the repeated-denial threshold.
- `member3_audit_log_read_errors`: Indicates whether audit-log reading failed.
- `member3_authorization_requests_total`: Authorization decisions processed by the API.

Prometheus scrapes the authorization API every 15 seconds using the
`member3-authorization-api` target.

The integration was verified successfully:
- Prometheus target status: UP
- Audit-log read errors: 0
- Recorded ALLOW decisions: 1
- Recorded DENY decisions: 121
- Suspicious users detected: 1