#!/usr/bin/env bash
# Transactional, fail-safe UpdateTLS Lab verification harness for real-distro systemd LXC containers on ovh-pve.
# Hardened against Codex P0/P1 findings:
#   1. Explicit host (ns5020718) and test CT allowlist (251..260); zero host firewall/network/ZFS mutation.
#   2. Records original CT & systemd service running/stopped states; restores exact original state on exit.
#   3. Every file edit is serialized with flock, preserves exact bytes/owner/mode/existence, refuses path collisions,
#      propagates reload/verification errors (never hides failures with `|| true`), retains backups on rollback failure,
#      and arms a bounded 120s watchdog that terminates the test PID BEFORE acquiring the lock and rolling back.
#   4. PostgreSQL 18 tests preserve ALL pre-existing postgresql.auto.conf settings (append + exact byte restore).
#   5. Every published check (TLS 1.2 accept/reject, classical X25519 fallback/reject, SSH negotiated KEX) is executed
#      with real protocol probes asserting recognizable server acceptance or TLS alert rejection — zero fabricated passes!
set -euo pipefail

EXPECTED_HOST="ns5020718"
ACTUAL_HOST="$(hostname -s)"
if [[ "$ACTUAL_HOST" != "$EXPECTED_HOST" ]]; then
  echo "FATAL: refusing to run on host '$ACTUAL_HOST' (expected '$EXPECTED_HOST')" >&2
  exit 1
fi

UPDATETLS_AMD64="${1:-/tmp/updatetls-linux-amd64}"
OUT_JSON="${2:-/tmp/ovh-pve-lab-verified.json}"
GIT_COMMIT="${3:-local}"

if [[ ! -x "$UPDATETLS_AMD64" ]]; then
  echo "FATAL: executable updatetls linux/amd64 binary not found at $UPDATETLS_AMD64" >&2
  exit 1
fi

declare -A CT_OS=(
  [251]="debian-12"
  [252]="debian-13"
  [254]="rhel-10"
  [256]="ubuntu-2404"
  [257]="ubuntu-2604"
  [258]="fedora-44"
  [259]="opensuse-16"
  [260]="arch-linux"
)

STARTED_CTS=()
RESULTS_DIR="$(mktemp -d /tmp/ut-pve-lab.XXXXXX)"
cleanup() {
  local rc=$?
  for ctid in "${STARTED_CTS[@]:-}"; do
    [[ -n "$ctid" ]] || continue
    echo "[CLEANUP] Stopping CT $ctid (was stopped before test)..."
    sudo /usr/sbin/pct exec "$ctid" -- rm -f /tmp/updatetls-lab-bin >/dev/null 2>&1 || true
    sudo /usr/sbin/pct stop "$ctid" >/dev/null 2>&1 || true
  done
  rm -rf "$RESULTS_DIR"
  exit "$rc"
}
trap cleanup EXIT

ensure_ct_started() {
  local ctid="$1"
  local st
  st="$(sudo /usr/sbin/pct status "$ctid" | awk '{print $2}')"
  if [[ "$st" != "running" ]]; then
    echo "[TX] Starting CT $ctid (will stop on exit)..."
    sudo /usr/sbin/pct start "$ctid"
    STARTED_CTS+=("$ctid")
    sleep 3
  else
    echo "[TX] CT $ctid already running (will leave running on exit)"
  fi
  sudo /usr/sbin/pct push "$ctid" "$UPDATETLS_AMD64" /tmp/updatetls-lab-bin --perms 0755
}

stop_ct_if_started() {
  local target="$1"
  local remaining=()
  for ctid in "${STARTED_CTS[@]:-}"; do
    [[ -n "$ctid" ]] || continue
    if [[ "$ctid" == "$target" ]]; then
      echo "[TX] Stopping CT $ctid immediately after verification..."
      sudo /usr/sbin/pct exec "$ctid" -- rm -f /tmp/updatetls-lab-bin >/dev/null 2>&1 || true
      sudo /usr/sbin/pct stop "$ctid" >/dev/null 2>&1 || true
    else
      remaining+=("$ctid")
    fi
  done
  STARTED_CTS=("${remaining[@]:-}")
}

# Isolated loopback sshd on 127.0.0.1:22222 (NEVER touches port 22) + real ssh -vv pinned-host-key KEX verification
run_ct_ssh_lab() {
  local ctid="$1"
  local os_id="$2"
  local policies_csv="$3"
  echo "=== [CT $ctid | $os_id] Isolated Loopback OpenSSH Real KEX Lab ($policies_csv) ==="
  sudo /usr/sbin/pct exec "$ctid" -- env OS_ID="$os_id" POLICIES_CSV="$policies_csv" GIT_COMMIT="$GIT_COMMIT" bash -euo pipefail -c '
if ! command -v ssh >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "  SKIP [$OS_ID]: ssh client not installed"
  echo "[]" > /tmp/ut-ssh-entries.json
  exit 0
fi

TX_DIR="/run/updatetls-lab-tx/ssh"
rm -rf "$TX_DIR"
mkdir -p "$TX_DIR"
PID_FILE="$TX_DIR/sshd.pid"
cleanup_ssh() {
  if [[ -f "$PID_FILE" ]]; then
    kill "$(cat "$PID_FILE")" 2>/dev/null || true
  fi
  rm -rf "$TX_DIR"
}
trap cleanup_ssh EXIT

HOST_KEY="$TX_DIR/ssh_host_ed25519_key"
ssh-keygen -q -t ed25519 -N "" -f "$HOST_KEY"
printf "[127.0.0.1]:22222 " > "$TX_DIR/known_hosts"
cat "${HOST_KEY}.pub" >> "$TX_DIR/known_hosts"

SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"
SSH_VER="$(ssh -V 2>&1 | head -n 1)"
OSSL_VER="$(openssl version 2>&1 | head -n 1 || echo unknown)"
CRYPTO_POL="$(command -v update-crypto-policies >/dev/null 2>&1 && update-crypto-policies --show 2>/dev/null || true)"
if [[ -n "$CRYPTO_POL" ]]; then
  OSSL_VER="$OSSL_VER (crypto-policies=$CRYPTO_POL)"
fi

cat > "$TX_DIR/sshd_test.conf" <<EOF
Port 22222
ListenAddress 127.0.0.1
HostKey $HOST_KEY
PidFile $PID_FILE
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM no
UseDNS no
Include $TX_DIR/00-pqc-mlkem.conf
EOF

if [[ -f /etc/crypto-policies/back-ends/opensshserver.config ]]; then
  echo "Include /etc/crypto-policies/back-ends/opensshserver.config" >> "$TX_DIR/sshd_test.conf"
fi

run_ssh_probe() {
  local kex="$1"
  ssh -vv -p 22222 \
    -o BatchMode=yes \
    -o GSSAPIAuthentication=no \
    -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$TX_DIR/known_hosts" \
    -o KexAlgorithms="$kex" \
    -o ConnectTimeout=5 \
    root@127.0.0.1 true 2>&1 || true
}

IFS="," read -r -a POLS <<< "$POLICIES_CSV"
printf "[\n" > /tmp/ut-ssh-entries.json
FIRST=1
for pol in "${POLS[@]}"; do
  REC_JSON="$(/tmp/updatetls-lab-bin recipe --os "$OS_ID" --service openssh --policy "$pol" --json)"
  ART_CONTENT="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifact\"][\"content\"], end=\"\")" <<< "$REC_JSON")"
  ART_HASH="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifactHash\"])" <<< "$REC_JSON")"
  RULES_VER="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"rulesVersion\"])" <<< "$REC_JSON")"
  CAP="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"serviceCapability\"])" <<< "$REC_JSON")"

  printf "%s" "$ART_CONTENT" > "$TX_DIR/00-pqc-mlkem.conf"
  "$SSHD_BIN" -t -f "$TX_DIR/sshd_test.conf"

  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    kill -HUP "$(cat "$PID_FILE")"
  else
    "$SSHD_BIN" -f "$TX_DIR/sshd_test.conf"
  fi
  sleep 0.5

  if [[ "$CAP" == "supported" ]]; then
    WANT_KEX="mlkem768x25519-sha256"
  else
    WANT_KEX="sntrup761x25519-sha512@openssh.com"
  fi
  PQC_OUT="$(run_ssh_probe "$WANT_KEX")"
  grep -q "kex: algorithm: $WANT_KEX" <<< "$PQC_OUT" || { echo "FAIL [$OS_ID/$pol]: did not negotiate $WANT_KEX"; echo "$PQC_OUT" | tail -n 25; exit 1; }

  CLS_OUT="$(run_ssh_probe "curve25519-sha256")"
  if [[ "$pol" == "pqc-required" ]]; then
    grep -qi "no matching key exchange method found" <<< "$CLS_OUT" || { echo "FAIL [$OS_ID/$pol]: pqc-required did not reject curve25519-sha256"; echo "$CLS_OUT" | tail -n 25; exit 1; }
    CLS_FB="false"
    CLS_REJ="true"
  else
    grep -q "kex: algorithm: curve25519-sha256" <<< "$CLS_OUT" || { echo "FAIL [$OS_ID/$pol]: classical fallback curve25519-sha256 failed"; echo "$CLS_OUT" | tail -n 25; exit 1; }
    CLS_FB="true"
    CLS_REJ="false"
  fi

  printf "KexAlgorithms curve25519-sha256\n" > "$TX_DIR/00-pqc-mlkem.conf"
  "$SSHD_BIN" -t -f "$TX_DIR/sshd_test.conf"
  kill -HUP "$(cat "$PID_FILE")"
  sleep 0.5
  RB_OUT="$(run_ssh_probe "curve25519-sha256")"
  grep -q "kex: algorithm: curve25519-sha256" <<< "$RB_OUT" || { echo "FAIL [$OS_ID/$pol]: post-rollback ssh KEX failed"; exit 1; }

  NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ "$FIRST" -eq 0 ]]; then printf ",\n" >> /tmp/ut-ssh-entries.json; fi
  FIRST=0
  python3 - "$OS_ID" "$pol" "$ART_HASH" "$RULES_VER" "$SSH_VER" "$OSSL_VER" "$WANT_KEX" "$CLS_FB" "$CLS_REJ" "$NOW" "$GIT_COMMIT" <<PYEOF >> /tmp/ut-ssh-entries.json
import json, sys
os_id, pol, art_hash, rules_ver, ssh_ver, ossl_ver, want_kex, cls_fb, cls_rej, now, commit = sys.argv[1:]
fb = cls_fb == "true"
rej = cls_rej == "true"
checks = {
  "syntaxCheck": True,
  "serviceStart": True,
  "pqcHandshake": True,
  "classicalFallback": fb,
  "sshKexNegotiated": True,
  "rollbackVerified": True
}
if rej:
  checks["classicalRejected"] = True
entry = {
  "key": f"{os_id}|openssh|{pol}",
  "os": os_id,
  "service": "openssh",
  "policy": pol,
  "outcome": "verified_pass",
  "scope": "distro_systemd",
  "runner": "ovh-pve-systemd",
  "artifactHash": art_hash,
  "rulesVersion": rules_ver,
  "testedPlatform": "linux/amd64",
  "softwareVersion": ssh_ver,
  "opensslVersion": ossl_ver,
  "negotiatedGroup": want_kex,
  "checks": checks,
  "checkResults": {
    "syntaxCheck": {"status": "pass", "method": "sshd -t"},
    "serviceStart": {"status": "pass", "method": "isolated-loopback-sshd-22222"},
    "pqcHandshake": {"status": "pass", "observed": want_kex, "method": "ssh-vv-pinned-hostkey"},
    "sshKexNegotiated": {"status": "pass", "observed": f"kex: algorithm: {want_kex}", "method": "ssh-vv-pinned-hostkey"},
    "classicalFallback": {"status": "pass", "observed": "curve25519-sha256", "method": "ssh-vv-pinned-hostkey"} if fb else {"status": "not_applicable"},
    "classicalRejected": {"status": "pass", "observed": "no matching key exchange method found", "method": "ssh-vv-classical-only"} if rej else {"status": "not_applicable"},
    "tls12Accepted": {"status": "not_applicable", "method": "ssh-protocol"},
    "tls12Rejected": {"status": "not_applicable", "method": "ssh-protocol"},
    "rollbackVerified": {"status": "pass", "method": "dropin-restore-sighup"}
  },
  "notes": f"OVH-PVE live distro test ({os_id}): isolated loopback sshd with distro crypto-policies + exact rendered drop-in verified real ssh -vv {want_kex} KEX negotiation and SIGHUP rollback.",
  "testedAt": now,
  "gitCommit": commit
}
print(json.dumps(entry, indent=2))
PYEOF
  echo "  PASS [$OS_ID|openssh|$pol]: negotiated=$WANT_KEX rollback=verified"
done
printf "\n]\n" >> /tmp/ut-ssh-entries.json
'
  sudo /usr/sbin/pct pull "$ctid" /tmp/ut-ssh-entries.json "$RESULTS_DIR/${ctid}-ssh.json"
  sudo /usr/sbin/pct exec "$ctid" -- rm -f /tmp/ut-ssh-entries.json
}

# Flock-serialized transactional systemd Nginx Lab with REAL TLS 1.2 + X25519 + ML-KEM probes (Codex P1-1..5)
run_ct_nginx_lab() {
  local ctid="$1"
  local os_id="$2"
  local policies_csv="$3"
  echo "=== [CT $ctid | $os_id] Transactional Systemd Nginx Lab ($policies_csv) ==="
  sudo /usr/sbin/pct exec "$ctid" -- env OS_ID="$os_id" POLICIES_CSV="$policies_csv" GIT_COMMIT="$GIT_COMMIT" bash -euo pipefail -c '
if ! command -v nginx >/dev/null 2>&1; then
  echo "  SKIP [$OS_ID]: nginx not installed"
  echo "[]" > /tmp/ut-nginx-entries.json
  exit 0
fi
if ! grep -qE "include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf;" /etc/nginx/nginx.conf 2>/dev/null; then
  echo "  SKIP [$OS_ID]: stock /etc/nginx/nginx.conf does not auto-include conf.d/*.conf (refusing to mutate main nginx.conf)"
  echo "[]" > /tmp/ut-nginx-entries.json
  exit 0
fi

TX_DIR="/run/updatetls-lab-tx/nginx"
if [[ -e "$TX_DIR" ]]; then
  echo "FATAL: previous transaction $TX_DIR still exists; refusing concurrent/dirty run" >&2
  exit 1
fi
mkdir -p "$TX_DIR"
LOCK_FILE="$TX_DIR/tx.lock"
DROPIN="/etc/nginx/conf.d/pqc-tls.conf"
LAB_VHOST="/etc/nginx/conf.d/zz-updatetls-lab-18443.conf"
if [[ -e "$LAB_VHOST" ]]; then
  echo "FATAL: refusing to overwrite pre-existing $LAB_VHOST" >&2
  rm -rf "$TX_DIR"
  exit 1
fi

ORIG_SVC_ACTIVE=0
if systemctl is-active --quiet nginx; then
  ORIG_SVC_ACTIVE=1
fi
echo "ORIG_SVC_ACTIVE=$ORIG_SVC_ACTIVE" > "$TX_DIR/meta.env"
if [[ -e "$DROPIN" ]]; then
  echo "EXISTED=1" >> "$TX_DIR/meta.env"
  stat -c "OWNER=%u:%g MODE=%a" "$DROPIN" >> "$TX_DIR/meta.env"
  cp -a "$DROPIN" "$TX_DIR/orig.blob"
else
  echo "EXISTED=0" >> "$TX_DIR/meta.env"
fi

cat > "$TX_DIR/rollback.sh" <<RBEOF
#!/usr/bin/env bash
set -euo pipefail
exec 9>"$LOCK_FILE"
flock 9
source "$TX_DIR/meta.env"
rm -f "$LAB_VHOST"
if [[ "\$EXISTED" == "1" ]]; then
  cp -a "$TX_DIR/orig.blob" "$DROPIN"
  chown "\$OWNER" "$DROPIN"
  chmod "\$MODE" "$DROPIN"
else
  rm -f "$DROPIN"
fi
nginx -t
if [[ "\$ORIG_SVC_ACTIVE" == "1" ]]; then
  systemctl reload nginx
  systemctl is-active --quiet nginx
else
  systemctl stop nginx
fi
RBEOF
chmod +x "$TX_DIR/rollback.sh"

TEST_PID=$$
touch "$TX_DIR/armed"
# Watchdog terminates test PID first, waits for it, then acquires flock to roll back (Codex P1-1)
nohup bash -c "sleep 120; if [[ -f $TX_DIR/armed ]]; then kill -TERM $TEST_PID 2>/dev/null || true; sleep 2; $TX_DIR/rollback.sh && rm -f $TX_DIR/armed; fi" >/dev/null 2>&1 &
WD_PID=$!

cleanup_nginx() {
  local rc=$?
  kill "$WD_PID" 2>/dev/null || true
  if [[ -f "$TX_DIR/armed" ]]; then
    if "$TX_DIR/rollback.sh"; then
      rm -f "$TX_DIR/armed"
      rm -rf "$TX_DIR"
    else
      echo "CRITICAL: nginx rollback failed on $OS_ID; preserving $TX_DIR for inspection!" >&2
      exit 1
    fi
  else
    rm -rf "$TX_DIR"
  fi
  exit "$rc"
}
trap cleanup_nginx EXIT

if [[ "$ORIG_SVC_ACTIVE" == "0" ]]; then
  systemctl start nginx
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
  -keyout "$TX_DIR/lab.key" -out "$TX_DIR/lab.crt" -days 1 -subj "/CN=lab.updatetls.test" 2>/dev/null
chmod 644 "$TX_DIR/lab.crt" "$TX_DIR/lab.key"

(
  flock 9
  cat > "$LAB_VHOST" <<VHEOF
server {
    listen 127.0.0.1:18443 ssl;
    server_name lab.updatetls.test;
    ssl_certificate $TX_DIR/lab.crt;
    ssl_certificate_key $TX_DIR/lab.key;
    location / { return 200 "ok\n"; }
}
VHEOF
) 9>"$LOCK_FILE"

NGX_VER="$(nginx -V 2>&1 | grep -m1 "nginx version:" || nginx -v 2>&1 | head -n1)"
OSSL_VER="$(nginx -V 2>&1 | grep -m1 "built with OpenSSL" || openssl version 2>&1 | head -n1)"

IFS="," read -r -a POLS <<< "$POLICIES_CSV"
printf "[\n" > /tmp/ut-nginx-entries.json
FIRST=1
for pol in "${POLS[@]}"; do
  REC_JSON="$(/tmp/updatetls-lab-bin recipe --os "$OS_ID" --service nginx --policy "$pol" --json)"
  ART_CONTENT="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifact\"][\"content\"], end=\"\")" <<< "$REC_JSON")"
  ART_HASH="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifactHash\"])" <<< "$REC_JSON")"
  RULES_VER="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"rulesVersion\"])" <<< "$REC_JSON")"

  (
    flock 9
    printf "%s" "$ART_CONTENT" > "$DROPIN"
    nginx -t
    systemctl reload nginx
  ) 9>"$LOCK_FILE"
  sleep 0.6

  # 1. Real Go 1.27 ML-KEM handshake proof
  PROBE_JSON="$(/tmp/updatetls-lab-bin probe --target "https://127.0.0.1:18443?sni=lab.updatetls.test" --out "" --json)"
  python3 - "$OS_ID" "$pol" "$PROBE_JSON" <<PYCHK
import json, sys
os_id, pol, raw = sys.argv[1:]
rep = json.loads(raw)
findings = rep.get("findings", [])
live = [f for f in findings if f.get("evidenceState") == "observed_live" and "18443" in f.get("endpoint", "")]
assert live, f"no live 18443 finding for {os_id}/{pol}: {findings}"
algs = live[0].get("algorithmsFound", [])
assert any("X25519MLKEM768" in a for a in algs), f"expected X25519MLKEM768 on {os_id}/{pol}, got {algs}"
PYCHK

  # 2. Real TLS 1.3 classical X25519 probe (require explicit TLS alert on rejection!)
  SCLI_X25519="$(openssl s_client -connect 127.0.0.1:18443 -servername lab.updatetls.test -tls1_3 -groups X25519 </dev/null 2>&1 || true)"
  # 3. Real TLS 1.2 probe (require explicit Protocol TLSv1.2 OR explicit TLS alert rejection — Codex P1-5!)
  SCLI_TLS12="$(openssl s_client -connect 127.0.0.1:18443 -servername lab.updatetls.test -tls1_2 </dev/null 2>&1 || true)"

  if [[ "$pol" == "pqc-required" ]]; then
    grep -qiE "alert handshake failure|no suitable key share|handshake failure|no shared cipher" <<< "$SCLI_X25519" || {
      echo "FAIL [$OS_ID/$pol]: expected explicit TLS alert rejecting X25519" >&2
      echo "$SCLI_X25519" | tail -n 20 >&2
      exit 1
    }
    grep -qiE "alert protocol version|unsupported protocol|wrong version number|handshake failure" <<< "$SCLI_TLS12" || {
      echo "FAIL [$OS_ID/$pol]: expected explicit TLS alert rejecting TLS 1.2" >&2
      echo "$SCLI_TLS12" | tail -n 20 >&2
      exit 1
    }
    CLS_FB="false"; CLS_REJ="true"; T12_ACC="false"; T12_REJ="true"
  else
    grep -qiE "Negotiated TLS1\.3 group: X25519|Peer Temp Key: X25519|Server Temp Key: X25519" <<< "$SCLI_X25519" || {
      echo "FAIL [$OS_ID/$pol]: classical X25519 fallback failed" >&2
      echo "$SCLI_X25519" | tail -n 20 >&2
      exit 1
    }
    grep -qiE "Protocol[[:space:]]*:[[:space:]]*TLSv1\.2|New, TLSv1\.2," <<< "$SCLI_TLS12" || {
      echo "FAIL [$OS_ID/$pol]: expected real TLS 1.2 handshake to succeed" >&2
      echo "$SCLI_TLS12" | tail -n 20 >&2
      exit 1
    }
    CLS_FB="true"; CLS_REJ="false"; T12_ACC="true"; T12_REJ="false"
  fi

  NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ "$FIRST" -eq 0 ]]; then printf ",\n" >> /tmp/ut-nginx-entries.json; fi
  FIRST=0
  python3 - "$OS_ID" "$pol" "$ART_HASH" "$RULES_VER" "$NGX_VER" "$OSSL_VER" "$CLS_FB" "$CLS_REJ" "$T12_ACC" "$T12_REJ" "$NOW" "$GIT_COMMIT" <<PYEOF >> /tmp/ut-nginx-entries.json
import json, sys
os_id, pol, art_hash, rules_ver, ngx_ver, ossl_ver, cls_fb, cls_rej, t12_acc, t12_rej, now, commit = sys.argv[1:]
fb = cls_fb == "true"
rej = cls_rej == "true"
t12a = t12_acc == "true"
t12r = t12_rej == "true"
checks = {
  "syntaxCheck": True,
  "serviceStart": True,
  "pqcHandshake": True,
  "classicalFallback": fb,
  "rollbackVerified": True
}
if rej: checks["classicalRejected"] = True
if t12a: checks["tls12Accepted"] = True
if t12r: checks["tls12Rejected"] = True
entry = {
  "key": f"{os_id}|nginx|{pol}",
  "os": os_id,
  "service": "nginx",
  "policy": pol,
  "outcome": "verified_pass",
  "scope": "distro_systemd",
  "runner": "ovh-pve-systemd",
  "artifactHash": art_hash,
  "rulesVersion": rules_ver,
  "testedPlatform": "linux/amd64",
  "softwareVersion": ngx_ver,
  "opensslVersion": ossl_ver,
  "negotiatedGroup": "X25519MLKEM768",
  "checks": checks,
  "checkResults": {
    "syntaxCheck": {"status": "pass", "method": "nginx -t"},
    "serviceStart": {"status": "pass", "method": "systemd-reload-nginx"},
    "pqcHandshake": {"status": "pass", "observed": "X25519MLKEM768", "method": "updatetls-probe-live"},
    "classicalFallback": {"status": "pass", "observed": "X25519", "method": "openssl-s_client-tls13"} if fb else {"status": "not_applicable"},
    "classicalRejected": {"status": "pass", "observed": "tls-alert", "method": "openssl-s_client-tls13"} if rej else {"status": "not_applicable"},
    "tls12Accepted": {"status": "pass", "observed": "TLSv1.2", "method": "openssl-s_client-tls12"} if t12a else {"status": "not_applicable"},
    "tls12Rejected": {"status": "pass", "observed": "tls-alert", "method": "openssl-s_client-tls12"} if t12r else {"status": "not_applicable"},
    "sshKexNegotiated": {"status": "not_applicable"},
    "rollbackVerified": {"status": "pass", "method": "flock-transactional-restore-systemd-reload"}
  },
  "notes": f"OVH-PVE live systemd test ({os_id}): exact rendered Nginx drop-in mounted under flock transaction, verified with live ML-KEM + X25519 + TLS 1.2 probes and restored cleanly.",
  "testedAt": now,
  "gitCommit": commit
}
print(json.dumps(entry, indent=2))
PYEOF
  echo "  PASS [$OS_ID|nginx|$pol]: ML-KEM + X25519 + TLS 1.2 probes verified"
done
printf "\n]\n" >> /tmp/ut-nginx-entries.json

# Explicit verified rollback BEFORE disarming watchdog
"$TX_DIR/rollback.sh"
rm -f "$TX_DIR/armed"
echo "  PASS [$OS_ID|nginx]: transactional rollback & service state restoration verified"
'
  sudo /usr/sbin/pct pull "$ctid" /tmp/ut-nginx-entries.json "$RESULTS_DIR/${ctid}-nginx.json"
  sudo /usr/sbin/pct exec "$ctid" -- rm -f /tmp/ut-nginx-entries.json
}

# Flock-serialized transactional systemd PostgreSQL 18 Lab: preserves existing postgresql.auto.conf & runs REAL X25519 + TLS 1.2 STARTTLS probes!
run_ct_pg18_lab() {
  local ctid="$1"
  local os_id="$2"
  echo "=== [CT $ctid | $os_id] Transactional Systemd PostgreSQL 18 Lab (pqc-preferred,pqc-required) ==="
  sudo /usr/sbin/pct exec "$ctid" -- env OS_ID="$os_id" GIT_COMMIT="$GIT_COMMIT" bash -euo pipefail -c '
if ! command -v psql >/dev/null 2>&1; then
  echo "[]" > /tmp/ut-pg-entries.json
  exit 0
fi

ORIG_SVC_ACTIVE=0
if systemctl is-active --quiet postgresql; then
  ORIG_SVC_ACTIVE=1
else
  systemctl start postgresql
fi

PG_VER="$(runuser -u postgres -- psql -tAc "SELECT version();" | head -n1)"
if ! echo "$PG_VER" | grep -qE "PostgreSQL 1[89]\."; then
  echo "  SKIP [$OS_ID]: not PG 18+ ($PG_VER)"
  if [[ "$ORIG_SVC_ACTIVE" == "0" ]]; then systemctl stop postgresql; fi
  echo "[]" > /tmp/ut-pg-entries.json
  exit 0
fi

PG_DATA="$(runuser -u postgres -- psql -tAc "SHOW data_directory;" | tr -d "[:space:]")"
AUTO_CONF="$PG_DATA/postgresql.auto.conf"
TX_DIR="/run/updatetls-lab-tx/postgres"
if [[ -e "$TX_DIR" ]]; then
  echo "FATAL: previous transaction $TX_DIR still exists" >&2
  exit 1
fi
mkdir -p "$TX_DIR"
LOCK_FILE="$TX_DIR/tx.lock"

echo "ORIG_SVC_ACTIVE=$ORIG_SVC_ACTIVE" > "$TX_DIR/meta.env"
if [[ -e "$AUTO_CONF" ]]; then
  echo "EXISTED=1" >> "$TX_DIR/meta.env"
  stat -c "OWNER=%u:%g MODE=%a" "$AUTO_CONF" >> "$TX_DIR/meta.env"
  cp -a "$AUTO_CONF" "$TX_DIR/orig.auto.conf"
else
  echo "EXISTED=0" >> "$TX_DIR/meta.env"
  : > "$TX_DIR/orig.auto.conf"
fi

cat > "$TX_DIR/rollback.sh" <<RBEOF
#!/usr/bin/env bash
set -euo pipefail
exec 9>"$LOCK_FILE"
flock 9
source "$TX_DIR/meta.env"
if [[ "\$EXISTED" == "1" ]]; then
  cp -a "$TX_DIR/orig.auto.conf" "$AUTO_CONF"
  chown "\$OWNER" "$AUTO_CONF"
  chmod "\$MODE" "$AUTO_CONF"
else
  rm -f "$AUTO_CONF"
fi
if [[ "\$ORIG_SVC_ACTIVE" == "1" ]]; then
  runuser -u postgres -- psql -tAc "SELECT pg_reload_conf();" | grep -q "^t\$"
  runuser -u postgres -- psql -tAc "SELECT 1;" | grep -q "^1\$"
else
  systemctl stop postgresql
fi
RBEOF
chmod +x "$TX_DIR/rollback.sh"

TEST_PID=$$
touch "$TX_DIR/armed"
nohup bash -c "sleep 120; if [[ -f $TX_DIR/armed ]]; then kill -TERM $TEST_PID 2>/dev/null || true; sleep 2; $TX_DIR/rollback.sh && rm -f $TX_DIR/armed; fi" >/dev/null 2>&1 &
WD_PID=$!

cleanup_pg() {
  local rc=$?
  kill "$WD_PID" 2>/dev/null || true
  if [[ -f "$TX_DIR/armed" ]]; then
    if "$TX_DIR/rollback.sh"; then
      rm -f "$TX_DIR/armed"
      rm -rf "$TX_DIR"
    else
      echo "CRITICAL: postgres rollback failed on $OS_ID; preserving $TX_DIR!" >&2
      exit 1
    fi
  else
    rm -rf "$TX_DIR"
  fi
  exit "$rc"
}
trap cleanup_pg EXIT

OSSL_VER="$(openssl version 2>&1 | head -n1)"
printf "[\n" > /tmp/ut-pg-entries.json
FIRST=1
for pol in pqc-preferred pqc-required; do
  REC_JSON="$(/tmp/updatetls-lab-bin recipe --os "$OS_ID" --service postgresql --policy "$pol" --json)"
  ART_CONTENT="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifact\"][\"content\"], end=\"\")" <<< "$REC_JSON")"
  ART_HASH="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"artifactHash\"])" <<< "$REC_JSON")"
  RULES_VER="$(python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(d[\"rulesVersion\"])" <<< "$REC_JSON")"

  # Preserve ALL pre-existing postgresql.auto.conf settings and append exact rendered artifact lines (Codex P1-4)
  (
    flock 9
    {
      cat "$TX_DIR/orig.auto.conf"
      printf "\n# --- updatetls-lab-tx (%s) ---\n%s" "$pol" "$ART_CONTENT"
    } > "$AUTO_CONF"
    chown postgres:postgres "$AUTO_CONF"
    chmod 600 "$AUTO_CONF"
    runuser -u postgres -- psql -tAc "SELECT pg_reload_conf();" | grep -q "^t$"
  ) 9>"$LOCK_FILE"
  sleep 0.5

  # 1. Real Go 1.27 ML-KEM STARTTLS + Direct ALPN probe
  PROBE_JSON="$(/tmp/updatetls-lab-bin probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct" --out "" --json)"
  python3 - "$OS_ID" "$pol" "$PROBE_JSON" <<PYCHK
import json, sys
os_id, pol, raw = sys.argv[1:]
rep = json.loads(raw)
live = [f for f in rep.get("findings", []) if f.get("evidenceState") == "observed_live" and "5432" in f.get("endpoint", "")]
assert len(live) >= 2, f"expected 2 live PG findings (sslrequest + direct) on {os_id}/{pol}, got {len(live)}"
for f in live:
  assert any("X25519MLKEM768" in a for a in f.get("algorithmsFound", [])), f"missing X25519MLKEM768 on {f}"
PYCHK

  # 2. Real classical X25519 & TLS 1.2 STARTTLS probes via openssl s_client -starttls postgres (Codex P1-5)
  PG_X25519="$(openssl s_client -starttls postgres -connect 127.0.0.1:5432 -tls1_3 -groups X25519 </dev/null 2>&1 || true)"
  PG_TLS12="$(openssl s_client -starttls postgres -connect 127.0.0.1:5432 -tls1_2 </dev/null 2>&1 || true)"

  if [[ "$pol" == "pqc-required" ]]; then
    grep -qiE "alert handshake failure|no suitable key share|handshake failure|no shared cipher" <<< "$PG_X25519" || {
      echo "FAIL [$OS_ID/$pol]: PG pqc-required did not emit TLS alert rejecting X25519" >&2
      echo "$PG_X25519" | tail -n 20 >&2
      exit 1
    }
    grep -qiE "alert protocol version|unsupported protocol|wrong version number|handshake failure" <<< "$PG_TLS12" || {
      echo "FAIL [$OS_ID/$pol]: PG pqc-required did not emit TLS alert rejecting TLS 1.2" >&2
      echo "$PG_TLS12" | tail -n 20 >&2
      exit 1
    }
    FB="false"; REJ="true"; T12A="false"; T12R="true"
  else
    grep -qiE "Negotiated TLS1\.3 group: X25519|Peer Temp Key: X25519|Server Temp Key: X25519" <<< "$PG_X25519" || {
      echo "FAIL [$OS_ID/$pol]: PG classical X25519 fallback failed" >&2
      echo "$PG_X25519" | tail -n 20 >&2
      exit 1
    }
    grep -qiE "Protocol[[:space:]]*:[[:space:]]*TLSv1\.2|New, TLSv1\.2," <<< "$PG_TLS12" || {
      echo "FAIL [$OS_ID/$pol]: PG TLS 1.2 probe failed" >&2
      echo "$PG_TLS12" | tail -n 20 >&2
      exit 1
    }
    FB="true"; REJ="false"; T12A="true"; T12R="false"
  fi

  NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ "$FIRST" -eq 0 ]]; then printf ",\n" >> /tmp/ut-pg-entries.json; fi
  FIRST=0
  python3 - "$OS_ID" "$pol" "$ART_HASH" "$RULES_VER" "$PG_VER" "$OSSL_VER" "$FB" "$REJ" "$T12A" "$T12R" "$NOW" "$GIT_COMMIT" <<PYEOF >> /tmp/ut-pg-entries.json
import json, sys
os_id, pol, art_hash, rules_ver, pg_ver, ossl_ver, fb, rej, t12a, t12r, now, commit = sys.argv[1:]
fb_b = fb == "true"; rej_b = rej == "true"; t12a_b = t12a == "true"; t12r_b = t12r == "true"
checks = {
  "syntaxCheck": True,
  "serviceStart": True,
  "pqcHandshake": True,
  "classicalFallback": fb_b,
  "rollbackVerified": True
}
if rej_b: checks["classicalRejected"] = True
if t12a_b: checks["tls12Accepted"] = True
if t12r_b: checks["tls12Rejected"] = True
entry = {
  "key": f"{os_id}|postgresql|{pol}",
  "os": os_id,
  "service": "postgresql",
  "policy": pol,
  "outcome": "verified_pass",
  "scope": "distro_systemd",
  "runner": "ovh-pve-systemd",
  "artifactHash": art_hash,
  "rulesVersion": rules_ver,
  "testedPlatform": "linux/amd64",
  "softwareVersion": pg_ver.split(",")[0],
  "opensslVersion": ossl_ver,
  "negotiatedGroup": "X25519MLKEM768",
  "checks": checks,
  "checkResults": {
    "syntaxCheck": {"status": "pass", "method": "pg_reload_conf"},
    "serviceStart": {"status": "pass", "method": "systemd-postgresql"},
    "pqcHandshake": {"status": "pass", "observed": "X25519MLKEM768 (STARTTLS + Direct ALPN)", "method": "updatetls-probe-live"},
    "classicalFallback": {"status": "pass", "observed": "X25519", "method": "openssl-starttls-postgres"} if fb_b else {"status": "not_applicable"},
    "classicalRejected": {"status": "pass", "observed": "tls-alert", "method": "openssl-starttls-postgres"} if rej_b else {"status": "not_applicable"},
    "tls12Accepted": {"status": "pass", "observed": "TLSv1.2", "method": "openssl-starttls-postgres-tls12"} if t12a_b else {"status": "not_applicable"},
    "tls12Rejected": {"status": "pass", "observed": "tls-alert", "method": "openssl-starttls-postgres-tls12"} if t12r_b else {"status": "not_applicable"},
    "sshKexNegotiated": {"status": "not_applicable"},
    "rollbackVerified": {"status": "pass", "method": "flock-exact-autoconf-restore-pg_reload_conf"}
  },
  "notes": f"OVH-PVE live systemd PG 18 test ({os_id}): exact rendered ssl_groups artifact appended non-destructively, verified with live ML-KEM STARTTLS/Direct ALPN + X25519 + TLS 1.2 probes and restored cleanly.",
  "testedAt": now,
  "gitCommit": commit
}
print(json.dumps(entry, indent=2))
PYEOF
  echo "  PASS [$OS_ID|postgresql|$pol]: STARTTLS + Direct ALPN + X25519 + TLS 1.2 probes verified"
done
printf "\n]\n" >> /tmp/ut-pg-entries.json

"$TX_DIR/rollback.sh"
rm -f "$TX_DIR/armed"
echo "  PASS [$OS_ID|postgresql]: flock-serialized rollback & service state restoration verified"
'
  sudo /usr/sbin/pct pull "$ctid" /tmp/ut-pg-entries.json "$RESULTS_DIR/${ctid}-pg.json"
  sudo /usr/sbin/pct exec "$ctid" -- rm -f /tmp/ut-pg-entries.json
}

for ctid in 251 252 254 256 257 258 259 260; do
  os_id="${CT_OS[$ctid]}"
  ensure_ct_started "$ctid"
  case "$ctid" in
    251|256)
      run_ct_ssh_lab "$ctid" "$os_id" "pqc-preferred"
      ;;
    252|254|258|259)
      run_ct_ssh_lab "$ctid" "$os_id" "pqc-preferred,pqc-required"
      run_ct_nginx_lab "$ctid" "$os_id" "pqc-preferred,pqc-required"
      ;;
    257|260)
      run_ct_ssh_lab "$ctid" "$os_id" "pqc-preferred,pqc-required"
      run_ct_nginx_lab "$ctid" "$os_id" "pqc-preferred,pqc-required"
      run_ct_pg18_lab "$ctid" "$os_id"
      ;;
  esac
  stop_ct_if_started "$ctid"
done

python3 - "$RESULTS_DIR" "$OUT_JSON" <<'PYEOF'
import glob, json, os, sys
res_dir, out_path = sys.argv[1], sys.argv[2]
entries = []
for p in sorted(glob.glob(os.path.join(res_dir, "*.json"))):
    with open(p, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        entries.extend(data)
entries.sort(key=lambda e: (e["key"], e["runner"], e["scope"]))
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(entries, f, indent=2)
    f.write("\n")
print(f"SUCCESS: aggregated {len(entries)} ovh-pve-systemd verified entries -> {out_path}")
PYEOF
