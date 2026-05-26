#!/usr/bin/env bash
# =============================================================================
# test-invalid-requests.sh
# Demonstrates all the ways HMAC authentication can fail (expects 401).
# =============================================================================

set -euo pipefail

BASE_URL="http://localhost:8080"
URI="/api/payment"
BODY='{"orderId":"DH001","amount":500000}'
TIMESTAMP=$(date +%s)
GOOD_SIGNATURE="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="  # intentionally wrong

echo "========================================================"
echo " Test 1 – Wrong signature"
echo "========================================================"
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: client-001" \
  -H "x-timestamp: ${TIMESTAMP}" \
  -H "x-signature: ${GOOD_SIGNATURE}" \
  -d "$BODY" | jq .

echo
echo "========================================================"
echo " Test 2 – Unknown client-id"
echo "========================================================"
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: hacker-999" \
  -H "x-timestamp: ${TIMESTAMP}" \
  -H "x-signature: ${GOOD_SIGNATURE}" \
  -d "$BODY" | jq .

echo
echo "========================================================"
echo " Test 3 – Missing signature header"
echo "========================================================"
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: client-001" \
  -H "x-timestamp: ${TIMESTAMP}" \
  -d "$BODY" | jq .

echo
echo "========================================================"
echo " Test 4 – Expired timestamp (6 minutes ago)"
echo "========================================================"
OLD_TIMESTAMP=$(( TIMESTAMP - 360 ))
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: client-001" \
  -H "x-timestamp: ${OLD_TIMESTAMP}" \
  -H "x-signature: ${GOOD_SIGNATURE}" \
  -d "$BODY" | jq .

echo
echo "========================================================"
echo " Test 5 – Tampered body (signature was for different body)"
echo "========================================================"
REAL_BODY='{"orderId":"DH001","amount":500000}'
REAL_RAW=$(printf "POST\n%s\n%s\n%s" "$URI" "$TIMESTAMP" "$REAL_BODY")
REAL_SIG=$(printf "%s" "$REAL_RAW" | openssl dgst -sha256 -hmac "my-super-secret-key-001" -binary | base64)

TAMPERED_BODY='{"orderId":"DH001","amount":9999999}'   # changed amount
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: client-001" \
  -H "x-timestamp: ${TIMESTAMP}" \
  -H "x-signature: ${REAL_SIG}" \
  -d "$TAMPERED_BODY" | jq .
