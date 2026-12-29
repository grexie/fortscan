#!/usr/bin/env bash
set -euo pipefail

# Mints a new Fortscan API key (`fs_live_...`), stores ONLY its SHA-256 hash in DynamoDB
# `fortscan_api_keys`, and prints the plaintext key ONCE for export as FORTSCAN_API_KEY.
#
# Usage:
#   ./deploy/mint-api-key.sh --label "tim-cli" --scopes "read,verify" --rpm 120

LABEL="cli-deploy"
SCOPES="read,verify"
RPM="120"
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

# FORTSCAN-017: Serialize the entire DynamoDB item safely via JSON.stringify (zero shell JSON injection)
# and clamp RPM strictly to server caps (120 RPM verify / 60 RPM read).
read -r EFFECTIVE_RPM ITEM_JSON < <(node -e '
const [keyHash, rawLabel, rawScopes, rawRpm, createdAt] = process.argv.slice(1);
const scopes = rawScopes
  .split(",")
  .map((x) => x.trim().toLowerCase())
  .filter((x) => x === "read" || x === "verify");
if (scopes.length === 0) scopes.push("read");
const maxRpm = scopes.includes("verify") ? 120 : 60;
const parsedRpm = Number.parseInt(rawRpm, 10);
const clampedRpm = Number.isFinite(parsedRpm) && parsedRpm > 0
  ? Math.max(6, Math.min(parsedRpm, maxRpm))
  : maxRpm;
const label = rawLabel.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, 64) || "cli-deploy";
const item = {
  key_hash: { S: keyHash },
  label: { S: label },
  scopes: { L: scopes.map((v) => ({ S: v })) },
  rpm: { N: String(clampedRpm) },
  enabled: { BOOL: true },
  created_at: { S: createdAt },
};
process.stdout.write(`${clampedRpm} ${JSON.stringify(item)}\n`);
' "$KEY_HASH" "$LABEL" "$SCOPES" "$RPM" "$CREATED_AT")

aws dynamodb put-item \
  --region "$REGION" \
  --table-name "$TABLE" \
  --item "$ITEM_JSON" >/dev/null

echo "Minted Fortscan API key (stored as SHA-256 ${KEY_HASH} in ${TABLE}):"
echo "  FORTSCAN_API_KEY=${API_KEY}"
echo "  Label:  ${LABEL}"
echo "  Scopes: ${SCOPES}"
echo "  Limit:  ${EFFECTIVE_RPM} req/min (clamped to server cap)"
