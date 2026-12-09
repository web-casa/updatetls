---
name: updatetls
description: Read-only post-quantum cryptography (PQC) readiness auditing, Chrome 2027 P-256 CA verification, TLSRef upgrade recipes, CycloneDX 1.7 CBOM diffing, and GB/T 38636 TLCP probing via the unified UpdateTLS Go 1.27 CLI and MCP server.
---

# UpdateTLS Agent Skill

Use this skill when the user asks to audit Linux/macOS host PQC readiness, check Chrome March 15, 2027 ECDSA P-256 CA impact, look up software/OS ML-KEM compatibility, generate safe TLS upgrade recipes, compare Before/After CycloneDX CBOM reports, or inspect GB/T 38636 TLCP 1.1 endpoints.

## Security & Privacy Boundaries (Mandatory)

1. **Read-only by design**: Never run arbitrary remote network scans without explicit user target authorization, and never auto-modify `/etc/nginx`, `/etc/ssh`, or `postgresql.conf` without showing the diff and receiving user approval.
2. **Zero telemetry**: `updatetls probe` and `updatetls mcp` operate 100% locally. Never upload host `report.json` or `cbom.json` to external servers.
3. **Never fake live evidence**: Distinguish `Observed Live` (wire handshake) from `Configured` (static config) and `Capable` (library version).

## Option A: Connect via MCP Server (`updatetls mcp`)

Add to Claude Code, Codex, or Antigravity MCP config:

```json
{
  "mcpServers": {
    "updatetls": {
      "command": "updatetls",
      "args": ["mcp"]
    }
  }
}
```

### Exposed Read-Only MCP Tools

| Tool | Purpose |
| --- | --- |
| `get_pqc_matrix` | Search the embedded 52-entry PQC compatibility database by category, status, or keyword |
| `check_component` | Inspect a specific product or Linux distro (e.g. `debian-13`, `openssl`, `postgresql-18`) |
| `get_upgrade_recipe` | Retrieve TLSRef-style policy settings (`compatible`, `modern`, `pqc-preferred`, `pqc-required`) and distro notes |
| `audit_local_host` | Run the local read-only host audit engine on this machine (zero upload) |
| `compare_reports` | Compute a deterministic Before/After diff between two local `report.json` paths |
| `get_migration_policy` | Query NIST IR 8547, Chrome March 15 2027 P-256 CA, Let's Encrypt MTC, UK NCSC, GB/T 38636, and China NGCC milestones |
| `scan_image_tar` | Scan a saved Docker/OCI container image tarball offline (zero Docker daemon needed) |
| `summarize_fleet` | Aggregate a local directory of `report.json` files into a fleet PQC readiness summary |

## Option B: Direct CLI Workflow

```bash
# 1. Baseline local host audit (writes report.json, cbom.json 1.7, report.md, report.html with 0600 perms)
updatetls probe --out /tmp/ut-before

# 2. Live loopback TLS verification (e.g., Nginx HTTPS or PostgreSQL 18 sslrequest/direct)
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --out /tmp/ut-after

# 3. Deterministic Before/After diff
updatetls diff --before /tmp/ut-before/report.json --after /tmp/ut-after/report.json

# 4. GB/T 38636 TLCP 1.1 wire probe (or full CGO/Tongsuo NTLS if built with scripts/build-tongsuo.sh)
updatetls tlcp-probe --target 127.0.0.1:443 --sni gm.example.cn

# 5. Offline container image scan & multi-host fleet summary
docker save myapp:prod -o /tmp/myapp.tar
updatetls image-scan --tar /tmp/myapp.tar --out /tmp/fleet/myapp
updatetls fleet-summary --dir /tmp/fleet --format md > /tmp/fleet-report.md
```
