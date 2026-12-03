
#!/usr/bin/env bash

set -e

API_URL="http://127.0.0.1:5000"
PROM_URL="http://127.0.0.1:9090"

echo "=== Member 3 Monitoring Health Check ==="

echo
echo "[1] Checking authorization API metrics..."

if curl -fsS "$API_URL/metrics" | grep -q "member3_authorization_requests_total"; then
    echo "PASS: Authorization metrics endpoint is responding."
else
    echo "FAIL: Authorization metrics endpoint unavailable."
    exit 1
fi

echo
echo "[2] Checking Prometheus target..."

TARGET=$(curl -fsSG "$PROM_URL/api/v1/query" \
    --data-urlencode 'query=up{job="member3-authorization-api"}')

if echo "$TARGET" | grep -q '"value":\[.*,"1"\]'; then
    echo "PASS: Prometheus authorization target is UP."
else
    echo "FAIL: Prometheus target is not UP."
    echo "$TARGET"
    exit 1
fi

echo
echo "[3] Checking authorization alert rule..."

RULES=$(curl -fsS "$PROM_URL/api/v1/rules")

if echo "$RULES" | grep -q "HighAuthorizationDenials"; then
    echo "PASS: HighAuthorizationDenials rule is loaded."
else
    echo "FAIL: Authorization alert rule was not found."
    exit 1
fi

echo
echo "All Member 3 monitoring checks passed."

