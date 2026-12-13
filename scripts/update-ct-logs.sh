#!/usr/bin/env bash
# Refresh the embedded Chrome CT Log List v3 snapshot (ct_logs.json) from Google gstatic,
# validating log_id == SHA256(SPKI DER) and preserving operator identities, state transition timestamps,
# temporal_interval bounds, and snapshot digest/timestamps.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_JSON="${ROOT_DIR}/engine/pkg/probe/chromeroots/ct_logs.json"
SRC_URL="https://www.gstatic.com/ct/log_list/v3/log_list.json"
TMP_RAW="$(mktemp)"
trap 'rm -f "$TMP_RAW"' EXIT

echo "Fetching official Chrome CT Log List v3 from ${SRC_URL}..."
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 "${SRC_URL}" -o "${TMP_RAW}"

python3 - "${TMP_RAW}" "${OUT_JSON}" "${SRC_URL}" <<'PY'
import base64, hashlib, json, sys
from datetime import datetime, timezone

raw_path, out_path, src_url = sys.argv[1:4]
raw_bytes = open(raw_path, "rb").read()
raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
doc = json.loads(raw_bytes.decode("utf-8"))

def parse_ts(s):
    if not s:
        return 0
    return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())

seen_ids = set()
logs_out = []

for op in doc.get("operators", []):
    op_name = (op.get("name") or "").strip()
    combined = [("rfc6962", l) for l in op.get("logs", [])] + [("tiled", l) for l in op.get("tiled_logs", [])]
    for log_type, log in combined:
        log_id_b64 = (log.get("log_id") or "").strip()
        key_b64 = (log.get("key") or "").strip()
        if not log_id_b64 or not key_b64:
            continue
        spki_der = base64.b64decode(key_b64)
        computed_id = base64.b64decode(log_id_b64)
        if hashlib.sha256(spki_der).digest() != computed_id:
            raise SystemExit(f"ERROR: log_id mismatch for {log.get('description')}")
        log_id_hex = computed_id.hex()
        if log_id_hex in seen_ids:
            raise SystemExit(f"ERROR: duplicate log_id {log_id_hex}")
        seen_ids.add(log_id_hex)

        state_obj = log.get("state") or {}
        state_name = "unknown"
        state_ts = 0
        for st in ("usable", "readonly", "qualified", "retired", "pending", "rejected"):
            if st in state_obj and isinstance(state_obj[st], dict):
                state_name = st
                state_ts = parse_ts(state_obj[st].get("timestamp"))
                break

        ti = log.get("temporal_interval") or {}
        ti_start = parse_ts(ti.get("start_inclusive"))
        ti_end = parse_ts(ti.get("end_exclusive"))

        entry = {
            "logIdHex": log_id_hex,
            "description": (log.get("description") or "").strip(),
            "operator": op_name,
            "logType": log_type,
            "keySpkiBase64": key_b64,
            "state": state_name,
            "stateTimestampSec": state_ts,
        }
        if ti_start > 0 or ti_end > 0:
            entry["temporalStartSec"] = ti_start
            entry["temporalEndSec"] = ti_end
        logs_out.append(entry)

if len(logs_out) < 20:
    raise SystemExit(f"ERROR: unexpectedly low CT log count ({len(logs_out)})")

logs_out.sort(key=lambda x: x["logIdHex"])
out_doc = {
    "source": src_url,
    "version": doc.get("version", ""),
    "logListTimestamp": doc.get("log_list_timestamp", ""),
    "retrievedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "sourceSha256": raw_sha256,
    "logCount": len(logs_out),
    "logs": logs_out,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(out_doc, f, indent=2)
    f.write("\n")

print(f"Updated {out_path}: version={out_doc['version']}, log_list_timestamp={out_doc['logListTimestamp']}, logs={len(logs_out)}")
PY
