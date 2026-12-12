# Member 3 – Security Operations Checklist

## Routine Monitoring

- [ ] Verify authorization API health.
- [ ] Confirm Prometheus is scraping application metrics.
- [ ] Review ALLOW and DENY authorization decisions.
- [ ] Monitor repeated access denials and suspicious users.
- [ ] Check audit log processing errors.
- [ ] Review generated security alerts.
- [ ] Validate exported security alert reports.

## Incident Investigation

- [ ] Identify the affected user and service.
- [ ] Review relevant audit log entries.
- [ ] Examine authorization decisions and timestamps.
- [ ] Determine whether access attempts indicate suspicious behavior.
- [ ] Document findings for further investigation.

## Monitoring Components

- Flask Authorization API
- Open Policy Agent
- Prometheus
- Grafana
- JSONL Security Audit Logs