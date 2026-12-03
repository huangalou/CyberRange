# CyberRange — A DetectOps Harness

**English** | [繁體中文](README.zh-TW.md)

**Vendor-accurate log generation → SIEM ingestion → detection validation, as a repeatable engineering loop.**

CyberRange is a detection-engineering harness built around a simple idea: SOC teams should be able to *prove* their detections work — continuously, against realistic telemetry, with measurable KPIs — instead of assuming rules fire because they parsed once.

Point it at a vendor/product/version, and it generates log streams that are faithful to the real format (FortiGate key-value, PAN-OS CSV/CEF, Windows Sysmon XML, CloudTrail JSON, ModSecurity audit JSON, …), ships them to your SIEM sinks (Wazuh, Elastic, file, syslog), and verifies that the expected detection rules actually fire.

```
┌──────────┐    ┌──────────┐    ┌───────────────┐    ┌──────────────────┐
│ catalog/ │ →  │ engine/  │ →  │ sinks         │ →  │ verify           │
│ 76 YAML  │    │ generate │    │ Wazuh / ELK   │    │ rule fired?      │
│ specs    │    │ + chain  │    │ syslog / file │    │ Time-to-Detect?  │
└──────────┘    └──────────┘    └───────────────┘    └──────────────────┘
```

## Why "DetectOps"

VulnOps manages the vulnerability lifecycle; DetectOps manages the **detection lifecycle** — from threat intel to catalog spec to deployed rule to *verified* detection, with regression on every change. CyberRange operationalizes three KPIs:

| KPI | Question it answers |
|---|---|
| **Time-to-Catalog** | How fast does a new advisory become a generatable, testable log spec? |
| **Time-to-Detect** | Once traffic flows, how fast does the rule fire? |
| **Time-to-Verified-Detection** | How fast from "rule written" to "proven firing against realistic samples"? |

## What's inside

- **`catalog/`** — 76 YAML log-format specs across 35 vendor/product lines (Fortinet, Palo Alto, Cisco ASA/Firepower, F5 ASM, Citrix NetScaler, Imperva, Microsoft Windows/Sysmon, Linux auditd/OpenSSH, Kubernetes audit, AWS CloudTrail, OWASP ModSecurity CRS, Trend Micro, Symantec, Sophos, McAfee, Kaspersky, F-Secure, Nginx, Apache, …). Schema v4: field generators (pool/faker/weighted), OCSF mapping, CEF header/extension mapping, `cti.iocs` and `vulnops.cve_refs` blocks.
- **`engine/`** — Python library + `cyberrange` CLI. Template-driven generation with realistic field distributions, rate control, time-window replay, multi-sink dispatch. 407 tests, plus an env-gated **ArcSight SmartConnector parse-compat axis** (`engine/tests/arcsight/`, 76 checks) that replays every catalog through an offline emulation of the SmartConnector regex / key-value / CEF / JSON parsers — set `ARCSIGHT_PARSERS` to a locally extracted parser bundle to enable; the proprietary bundle itself is never committed.
- **`api/` + `web/`** — FastAPI backend + Next.js UI: browse the catalog, preview samples, dispatch jobs, track history, reverse-lookup CVE → catalog → detection rule (`/vulnops`), CTI metrics dashboard (`/metrics`). 55 API tests.
- **`runbooks/`** — end-to-end validation runbooks for real campaigns, e.g. a FortiGate SSL-VPN exploitation **S3→S4 pivot detection slice** (auth-success → AD account-creation correlation) a supply-chain campaign pilot with custom Wazuh rule chains, and a **web path-enumeration** runbook that measures what a Wazuh `different_url` frequency rule actually counts — each with TDD fixtures (`tests/fixtures/wazuh-logtest/*/expected.json`), live-fire dual-shipping (Wazuh + Elastic), and detection-count verification.
- **`cti/` subsystem** — RSS advisory feeds → IoC extraction → catalog draft generation, closing the intel-to-detection loop.

## Design principles

1. **Catalog-first** — log formats are data (YAML specs), not code. Adding a vendor is a spec, not a fork.
2. **Generate, don't attack** — chain/campaign mode replays *telemetry* of multi-stage attacks; it never executes exploits or touches external targets.
3. **TDD for detections** — every rule ships with fixtures and an `expected.json`; regression is a first-class citizen.
4. **Dual-SIEM aware** — single source, dual output (Wazuh + Elastic) to validate both stacks against identical traffic.

## Quick start

```bash
# Engine + API (shared venv)
cd engine && python -m venv .venv && source .venv/bin/activate && pip install -e . -e ../api
cyberrange-api                    # http://127.0.0.1:8001

# Web UI
cd web && npm install && npm run dev   # http://localhost:3000

# Or straight from the CLI
cyberrange gen \
  --vendor fortinet --product fortios --version 7.4 --log-type traffic.forward \
  --count 1000 --rate 50 --sink udp://192.0.2.10:514
```

```bash
# Burst: 8 events / 120 s, to exercise frequency/timeframe rules (e.g. Wazuh 5712)
cyberrange gen \
  --vendor linux --product openssh --version 9.x --log-type auth.failure \
  --burst 8/120s --param 'kind_weights={"invalid_user": 1}' --param src_pool=203.0.113.5 \
  --sink udp://192.0.2.10:514
```

```bash
# Pin fields to hit one exact rule condition: a denied flow to a single
# destination on a specific port, stamped in the device's local time
cyberrange gen \
  --vendor fortinet --product fortios --version 7.4 --log-type traffic.forward \
  --count 1 --param src_cidr=198.51.100.7/32 --param 'dst_pool=["203.0.113.66"]' \
  --param dstport=8443 --param action=deny --param tz=+0800 \
  --sink udp://192.0.2.10:514
```

```bash
# Path enumeration: 150 distinct-ish paths from one source in 60 s, all 404,
# to exercise rules that count distinct URLs rather than events
cyberrange gen \
  --vendor nginx --product access --version 1.x --log-type access.combined \
  --burst 150/60s --param path_mode=enumerate \
  --param client_pool=203.0.113.5 --param status=404 \
  --sink udp://192.0.2.10:514
```

> `path_mode=enumerate` (nginx `access.combined` and its `cef.access` sibling) builds each path from `enum_dirs` × `enum_names` × `enum_exts` (1,440 combinations by default, all three overridable) instead of the ~20 fixed paths of the default `normal` mode. Paths are drawn at random, so expect a few repeats: 150 events give roughly 140 distinct paths. `path_mode=sweep` walks the same combinations in a fixed order with no repeats until all of them are used, for boundary tests that need exactly N distinct paths (see `runbooks/web-path-enumeration-detect.md`).

> A `--param` key is either a param the catalog declares (`src_cidr`, `dst_pool`, …) or the name of any field in the catalog (`dstport`, `action`, …), which pins that field to a fixed value instead of running its generator (when a name is both, the declared param wins). A pinned value is emitted verbatim, so keep it valid for the log format. A key that is neither is rejected, listing the valid names — a silently ignored typo would send events that do not match the condition you meant to test.

> `--param` values are strings, with one exception: a value starting with `[` or `{` is parsed as a JSON list/dict (as in `kind_weights` above). If it is not valid JSON it is kept as a plain string, so quote the whole `key=value` to stop the shell from eating the JSON quotes.

> IPs in docs use RFC 5737 documentation addresses (`192.0.2.x`). Configure your own sinks via `.env` (`CYBERRANGE_ALLOWED_SINK_HOSTS`) — see `.env.example`.

## Status

Active development. Catalog expansion (Azure AD sign-in), SSE job streaming, Triage Discipline regression scheduler, and chain-mode campaign playbooks are on the roadmap — see `CLAUDE.md` for project conventions.

## License

Apache-2.0
