#!/usr/bin/env bash
set -euo pipefail

# Mints a new Fortscan API key (`fs_live_...`), stores ONLY its SHA-256 hash in DynamoDB
# `fortscan_api_keys`, and prints the plaintext key ONCE for export as FORTSCAN_API_KEY.
#
# Usage:
#   ./deploy/mint-api-key.sh --label "tim-cli" --scopes "read,verify" --rpm 1200

LABEL="cli-deploy"
SCOPES="read,verify"
RPM="1200"
REGION="${AWS_REGION:-eu-west-1}"
TABLE="${FORTSCAN_API_KEYS_TABLE:-fortscan_api_keys}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --label) LABEL="$2"; shift 2 ;;
    --scopes) SCOPES="$2"; shift 2 ;;
    --rpm) RPM="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

RAW_HEX="$(openssl rand -hex 24)"
API_KEY="fs_live_${RAW_HEX}"
KEY_HASH="$(printf '%s' "$API_KEY" | shasum -a 256 | awk '{print $1}')"
CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

SCOPES_JSON=$(node -e '
const s = process.argv[1].split(",").map(x => x.trim().toLowerCase()).filter(Boolean);
console.log(JSON.stringify(s.map(v => ({ S: v }))));
' "$SCOPES")

aws dynamodb put-item \
  --region "$REGION" \
  --table-name "$TABLE" \
  --item "{
    \"key_hash\": {\"S\": \"${KEY_HASH}\"},
    \"label\": {\"S\": \"${LABEL}\"},
    \"scopes\": {\"L\": ${SCOPES_JSON}},
    \"rpm\": {\"N\": \"${RPM}\"},
    \"enabled\": {\"BOOL\": true},
    \"created_at\": {\"S\": \"${CREATED_AT}\"}
  }" >/dev/null

echo "Minted Fortscan API key (stored as SHA-256 ${KEY_HASH} in ${TABLE}):"
echo "  FORTSCAN_API_KEY=${API_KEY}"
echo "  Label:  ${LABEL}"
echo "  Scopes: ${SCOPES}"
echo "  Limit:  ${RPM} req/min"
