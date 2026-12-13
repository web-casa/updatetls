#!/usr/bin/env bash
# Refresh the embedded Chrome Root Store trust_anchors PEM snapshot AND full ConstraintSet metadata
# strictly from Chromium root_store.textproto + root_store.certs (never promoting additional_certs).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/engine/pkg/probe/chromeroots"
OUT_PEM="${OUT_DIR}/chrome_root_store.pem"
OUT_JSON="${OUT_DIR}/constraints.json"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Fetching official Chrome Root Store certs & textproto from Chromium..."
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT" \
  | base64 -d > "${TMP_DIR}/all.pem"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT" \
  | base64 -d > "${TMP_DIR}/root_store.textproto"

python3 - "${TMP_DIR}/all.pem" "${TMP_DIR}/root_store.textproto" "${OUT_PEM}" "${OUT_JSON}" <<'PY'
import base64, hashlib, json, re, sys
from datetime import datetime, timezone

all_pem_path, tp_path, out_pem_path, out_json_path = sys.argv[1:5]
pem_txt = open(all_pem_path, "r", encoding="utf-8").read()
tp_txt = open(tp_path, "r", encoding="utf-8").read()

ver_m = re.search(r'^version_major:\s*(\d+)', tp_txt, re.M)
ver_major = int(ver_m.group(1)) if ver_m else 0

pem_blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem_txt, re.S)
pem_by_sha = {}
for blk in pem_blocks:
    b64 = "".join(line.strip() for line in blk.splitlines() if not line.startswith("-----"))
    sha = hashlib.sha256(base64.b64decode(b64)).hexdigest().lower()
    pem_by_sha[sha] = blk.strip()

KNOWN_CONSTRAINT_FIELDS = {
    "sct_not_after_sec",
    "sct_all_after_sec",
    "min_version",
    "max_version_exclusive",
}

def extract_blocks(text, header_re):
    blocks = []
    pos = 0
    while True:
        m = re.search(header_re, text[pos:], re.M)
        if not m:
            break
        start = pos + m.end()
        depth = 1
        j = start
        while j < len(text) and depth > 0:
            if text[j] == '{':
                depth += 1
            elif text[j] == '}':
                depth -= 1
            j += 1
        blocks.append(text[start:j-1])
        pos = j
    return blocks

# Parse ONLY trust_anchors { ... } blocks (never additional_certs)
selected_pems = []
constraints_map = {}

for body in extract_blocks(tp_txt, r'^trust_anchors\s*\{'):
    sha_m = re.search(r'sha256_hex:\s*"([0-9a-fA-F]+)"', body)
    if not sha_m:
        continue
    sha = sha_m.group(1).lower()
    if sha not in pem_by_sha:
        raise SystemExit(f"ERROR: trust_anchor {sha} missing from root_store.certs!")
    selected_pems.append(pem_by_sha[sha])

    csets = []
    for cblk in extract_blocks(body, r'constraints\s*:?\s*\{'):
        fields = set(re.findall(r'^\s*([a-z0-9_]+)\s*[:{]', cblk, re.M))
        unknown = sorted(fields - KNOWN_CONSTRAINT_FIELDS)
        cs = {"hasUnknownFields": len(unknown) > 0}
        if unknown:
            cs["unknownFields"] = unknown
        if m_min := re.search(r'min_version:\s*"([^"]+)"', cblk):
            cs["minVersion"] = m_min.group(1)
        if m_max := re.search(r'max_version_exclusive:\s*"([^"]+)"', cblk):
            cs["maxVersionExclusive"] = m_max.group(1)
        if m_sna := re.search(r'sct_not_after_sec:\s*(\d+)', cblk):
            cs["sctNotAfterSec"] = int(m_sna.group(1))
        if m_saa := re.search(r'sct_all_after_sec:\s*(\d+)', cblk):
            cs["sctAllAfterSec"] = int(m_saa.group(1))
        csets.append(cs)

    anchor_unknown = bool(re.search(r'^\s*(enforce_anchor_constraints|permitted_dns_names)\s*:', body, re.M))
    if csets or anchor_unknown:
        sct_not_after = [c["sctNotAfterSec"] for c in csets if "sctNotAfterSec" in c]
        sct_all_after = [c["sctAllAfterSec"] for c in csets if "sctAllAfterSec" in c]
        constraints_map[sha] = {
            "hasConstraints": True,
            "hasUnknownAnchorConstraints": anchor_unknown,
            "maxSctNotAfterSec": max(sct_not_after) if sct_not_after else 0,
            "sctNotAfterSec": sct_not_after,
            "sctAllAfterSec": sct_all_after,
            "constraintSets": csets,
        }

if len(selected_pems) < 50:
    raise SystemExit(f"ERROR: unexpectedly low trust_anchor count ({len(selected_pems)})")

with open(out_pem_path, "w", encoding="utf-8") as f:
    f.write("\n".join(selected_pems) + "\n")

meta = {
    "versionMajor": ver_major,
    "snapshotDate": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    "trustAnchorCount": len(selected_pems),
    "constrainedAnchorCount": len(constraints_map),
    "constraints": constraints_map,
}
with open(out_json_path, "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2, sort_keys=True)
    f.write("\n")

print(f"Updated {out_pem_path} & {out_json_path}: version_major={ver_major}, trust_anchors={len(selected_pems)}, constrained={len(constraints_map)}")
PY
