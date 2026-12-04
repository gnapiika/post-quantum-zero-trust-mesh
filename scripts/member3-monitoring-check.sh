
#!/usr/bin/env bash

set -e

API_URL="http://127.0.0.1:5000"
PROM_URL="http://127.0.0.1:9090"

echo "=========================================="
echo " MEMBER 3 MONITORING HEALTH CHECK"
echo "=========================================="

echo
echo "[1] Checking authorization API metrics..."

METRICS=$(curl -fsS "$API_URL/metrics")

if echo "$METRICS" | grep -q "member3_authorization_requests_total"; then
    echo "PASS: Authorization metrics endpoint is working."
else
    echo "FAIL: Authorization metrics unavailable."
    exit 1
fi

echo
echo "[2] Checking Prometheus target..."

TARGET=$(curl -fsSG "$PROM_URL/api/v1/query" \
    --data-urlencode 'query=up{job="member3-authorization-api"}')

if echo "$TARGET" | grep -q '"value":\[.*,"1"\]'; then
    echo "PASS: Authorization API target is UP."
else
    echo "FAIL: Prometheus target is DOWN."
    exit 1
fi

echo
echo "[3] Checking Prometheus alert rules..."

RULES=$(curl -fsS "$PROM_URL/api/v1/rules")

if echo "$RULES" | grep -q "HighAuthorizationDenials"; then
    echo "PASS: HighAuthorizationDenials loaded."
else
    echo "FAIL: Denial alert not found."
    exit 1
fi

if echo "$RULES" | grep -q "AuthorizationAPIDown"; then
    echo "PASS: AuthorizationAPIDown loaded."
else
    echo "FAIL: API availability alert not found."
    exit 1
fi

echo
echo "[4] Checking recording rule..."

if echo "$RULES" | grep -q "member3:authorization_denials:rate5m"; then
    echo "PASS: Authorization denial recording rule loaded."
else
    echo "FAIL: Recording rule not found."
    exit 1
fi

echo
echo "=========================================="
echo " ALL MONITORING CHECKS PASSED"
echo "=========================================="
