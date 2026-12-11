# Member 3 – Security Operations Dashboard

## Overview

The Security Operations Dashboard provides a centralized Grafana view of authorization activity and audit-derived security metrics from the Zero-Trust authorization API.

It uses Prometheus as its data source and refreshes every 15 seconds.

## Dashboard Panels

### 1. Suspicious Users
Displays the number of users who exceed the configured repeated authorization denial threshold.

Metric:
`member3_suspicious_users`

### 2. Audit Events by Decision
Visualizes audit events grouped by authorization decision.

Decisions include:
- ALLOW
- DENY
- ERROR
- UNKNOWN

Metric:
`member3_audit_events_total`

### 3. Audit Log Read Errors
Indicates whether the audit log was successfully processed.

- `0`: Audit log processing succeeded.
- `1`: Audit log processing encountered an error.

Metric:
`member3_audit_log_read_errors`

### 4. Authorization Decisions
Displays authorization decisions recorded since the API process started.

Metric:
`member3_authorization_requests_total`

### 5. Historical Denied Audit Events
Displays the total number of DENY events recorded in the audit log.

Metric:
`member3_audit_events_total{decision="DENY"}`

## Security Monitoring and Operational Benefits

The dashboard improves security visibility by consolidating authorization decisions, audit activity, and suspicious access patterns into a single monitoring interface. It helps security operators identify repeated access denials, monitor authorization behavior, and detect audit processing issues. By integrating application-level audit data with Prometheus metrics and Grafana visualizations, the system supports faster security analysis, operational awareness, and informed incident investigation within the Zero-Trust environment.

## Architecture

Authorization API → JSONL Audit Log → Audit Metrics → Prometheus → Grafana Dashboard

## Data Source

- **Visualization:** Grafana
- **Metrics collection:** Prometheus
- **Metrics endpoint:** `/metrics`
- **Authorization API:** Flask
- **Audit log:** `monitoring/logs/security_events.jsonl`

## Purpose

The dashboard supports security monitoring by highlighting repeated access denials, tracking authorization outcomes, and identifying audit log processing failures.