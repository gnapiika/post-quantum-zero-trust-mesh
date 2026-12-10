# Member 3 — Security Operations and Authorization Monitoring

## Overview

Member 3 is responsible for security operations, policy-based authorization,
authorization monitoring, and alerting within the Post-Quantum Zero-Trust
Microsegmentation Mesh project.

The implementation integrates Open Policy Agent (OPA), a Flask authorization
API, Prometheus metrics, and an authorization-denial alert rule.

## Components

### 1. Open Policy Agent (OPA)

- Container: `member3-opa`
- Image: `openpolicyagent/opa:1.4.2`
- Endpoint: `http://127.0.0.1:8181`
- Policy directory: `policy/rego/`

OPA evaluates authorization decisions based on the configured Rego policies.

### 2. Authorization API

- Application: `member3/app.py`
- Endpoint: `http://127.0.0.1:5000`
- Authorization route: `/authorize`
- Health route: `/health`
- Metrics route: `/metrics`

The API forwards authorization decisions to OPA and returns the decision to
the requesting client.

Unauthorized requests are denied with HTTP 403.

### 3. Prometheus Monitoring

- Container: `member3-prometheus`
- Endpoint: `http://localhost:9090`
- Configuration: `monitoring/prometheus.yml`

Prometheus scrapes the authorization API metrics every 15 seconds.

The monitored target is:

`host.docker.internal:5000`

### 4. Authorization Metrics

The API exposes the counter:

`member3_authorization_requests_total`

The counter tracks authorization decisions using the `decision` label.

Example:

`member3_authorization_requests_total{decision="DENY"}`

This metric allows Prometheus to observe denied authorization requests.

## Alerting

### HighAuthorizationDenials

- Alert name: `HighAuthorizationDenials`
- Rule file: `monitoring/authorization-alerts.yml`
- Rule group: `member3-authorization-alerts`
- Severity: `warning`

PromQL expression:

```promql
sum(rate(member3_authorization_requests_total{decision="DENY"}[5m])) > 0.2
```

The alert uses a five-minute rate window and requires the condition to remain
true for one minute before firing.

The alert is designed to detect many sustained elevated rate of authorization
denials.

### AuthorizationAPIDown

- Alert name: `AuthorizationAPIDown`
- Severity: `critical`
- Expression: `up{job="member3-authorization-api"} == 0`
- Duration: 1 minute

This alert detects when Prometheus is unable to scrape the Member 3
authorization API for at least one minute.

## Demonstration and Verification

A denied authorization request can be submitted to the API using:

```bash
curl -i -X POST http://127.0.0.1:5000/authorize \
  -H "Content-Type: application/json" \
  -d '{"subject":{"user":"guest1","role":"guest"},"action":"delete","resource":{"service":"payment"}}'
```

Expected result:

- HTTP status: `403`
- Authorization decision: `DENY`

Check API metrics:

```bash
curl -s http://127.0.0.1:5000/metrics | grep member3_authorization_requests_total
```

Check Prometheus target health:

```promql
up{job="member3-authorization-api"}
```

A value of `1` indicates that the target is up.

Check the denial counter:

```promql
member3_authorization_requests_total{decision="DENY"}
```

Evaluate the denial rate:

```promql
sum(rate(member3_authorization_requests_total{decision="DENY"}[5m]))
```

Prometheus Alerts UI:

http://localhost:9090/alerts

## Verified Results

The following results were demonstrated during testing:

- Unauthorized guest deletion request was denied.
- The API recorded denied authorization requests.
- Prometheus successfully scraped the API metrics.
- Prometheus target health returned `1`.
- The `HighAuthorizationDenials` alert successfully transitioned to `FIRING`.

These results demonstrate the authorization telemetry and alert evaluation
workflow for the Member 3 component.

## Configuration Files

| File | Purpose |
|---|---|
| `member3/app.py` | Authorization API and metrics |
| `policy/rego/` | OPA authorization policies |
| `monitoring/prometheus.yml` | Prometheus scrape configuration |
| `monitoring/authorization-alerts.yml` | Authorization denial alert |
| `docker-compose.member3.yml` | OPA and Prometheus services |
| `tests/unit/test_authorization_api.py` | Authorization API unit tests |

## Starting Monitoring Services

From the project root:

```bash
docker compose -f docker-compose.member3.yml up -d opa prometheus
```

Check running services:

```bash
docker ps
```

Check Prometheus logs:

```bash
docker logs member3-prometheus --tail 40
```

## Validation

Validate Prometheus configuration:

```bash
docker run --rm \
  --entrypoint=promtool \
  -v "$PWD/monitoring:/etc/prometheus:ro" \
  prom/prometheus:v3.5.0 \
  check config /etc/prometheus/prometheus.yml
```

Validate alert rules:

```bash
docker run --rm \
  --entrypoint=promtool \
  -v "$PWD/monitoring:/etc/prometheus:ro" \
  prom/prometheus:v3.5.0 \
  check rules /etc/prometheus/authorization-alerts.yml
```

Run Member 3 API unit tests:

```bash
PYTHONPATH="$PWD" python -m pytest -q tests/unit/test_authorization_api.py
```

---

**Project:** Post-Quantum Zero-Trust Microsegmentation Mesh  
**Contribution:** Member 3 — Security Operations, Authorization Monitoring, and Alerting
