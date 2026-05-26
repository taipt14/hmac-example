#!/usr/bin/env bash
# =============================================================================
# test-valid-request.sh
# Generates a valid HMAC-SHA256 signature and calls POST /api/payment.
# Requires: curl, openssl, base64
# =============================================================================

set -euo pipefail

# ── Config ────────────────────────────────────────────────────────────────────
BASE_URL="http://localhost:8080"
CLIENT_ID="client-001"
SECRET_KEY="my-super-secret-key-001"

# ── Request data ──────────────────────────────────────────────────────────────
METHOD="POST"
URI="/api/payment"
BODY='{"orderId":"DH001","amount":500000}'
TIMESTAMP=$(date +%s)    # Unix epoch seconds

# ── Build raw data (must match HmacUtil.buildRawData order exactly) ───────────
# Format: METHOD\nURI\nTIMESTAMP\nBODY
RAW_DATA=$(printf "%s\n%s\n%s\n%s" "$METHOD" "$URI" "$TIMESTAMP" "$BODY")

echo "=== Raw data to sign ==="
echo "$RAW_DATA"
echo

# ── Generate HMAC-SHA256 signature ────────────────────────────────────────────
# openssl dgst -sha256 -hmac <key> -binary  →  raw bytes
# base64                                    →  Base64 string
SIGNATURE=$(printf "%s" "$RAW_DATA" | openssl dgst -sha256 -hmac "$SECRET_KEY" -binary | base64)

echo "=== Signature ==="
echo "$SIGNATURE"
echo

# ── Send request ──────────────────────────────────────────────────────────────
echo "=== Response ==="
curl -s -X POST "${BASE_URL}${URI}" \
  -H "Content-Type: application/json" \
  -H "x-client-id: ${CLIENT_ID}" \
  -H "x-timestamp: ${TIMESTAMP}" \
  -H "x-signature: ${SIGNATURE}" \
  -d "$BODY" | jq .
