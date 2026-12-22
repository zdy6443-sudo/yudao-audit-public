# API Security Audit Tool

[中文文档](README.md) | **English**

Turn ad-hoc, single-target Python scripts into a **config-driven, reusable** security testing framework. It works both with management platforms built on yudao / ruoyi-vue-pro (`profile=yudao`) and with **any system that exposes Swagger/OpenAPI** (`profile=generic`: in-house Spring, FastAPI, NestJS, Django, etc.).

**Zero third-party dependencies in the core**: built-in modules run on the Python standard library only, no `pip install` required, Python 3.8+. Optional external engines (`schemathesis` / `Wapiti` / `nuclei`) are opt-in; when missing they are skipped and recorded under uncovered capabilities. Current version **v2.5**.

> **Legal use**: Use this tool **only on systems you own or have explicit written authorization to test**. Unauthorized scanning may violate applicable laws (e.g. PRC Cybersecurity Law, Criminal Law art. 285/286). The tool is read-only by default (`write_mode=false`) and ships with no built-in targets. Users are solely responsible for ensuring their tests are authorized; authors and contributors accept no liability for misuse.

> **License**: [Apache-2.0](LICENSE) (commercial use and modification allowed; keep the copyright notice).

---

## What it is (and what it isn't)

**It is** a **gray-box API security audit / regression checker** for authorized environments. You provide the target, credentials, and run mode; it walks the real API surface with low concurrency and produces developer-facing evidence, CVSS/CWE ratings, and remediation advice.

**It is not**:

- **Not a generic vulnerability scanner** — unlike nuclei / AWVS, a bare URL is not enough; you must configure the target, login, and API prefix.
- **Not a full pentest platform** — no interactive request editing, traffic interception, or stateful exploit chains. Out-of-band (OOB) support is HTTP callback only (no DNS / interactive relay).
- **Not a business-logic checker** — payment amount tampering, approval-flow bypass, and similar issues need manual verification.

**Three perspectives** (all supported; see Quick start):

| Perspective | Input | Coverage | Use case |
|---|---|---|---|
| **Authenticated gray-box** | Admin credentials or token | 13 default modules, plus optional `cross_account`, `schema_fuzz`, `ext_wapiti` (16 total) | Pre-release audits, regression between versions |
| **Anonymous black-box** | Just an IP and port | Weak passwords, anonymous RPC exposure, path traversal, SMS flooding, user enumeration, config baseline, unauthenticated nuclei surface | Simulate an external attacker; no credentials at hand |
| **Write verification** | Credentials + pre-test baseline snapshot | Real upload/write on top of gray-box, turning "suspected" into "confirmed" | Closed-loop evidence, with a team able to rebuild the environment |

**One important reminder**: a real attacker has no admin account. Running only as admin can hide what is exposed anonymously. Run **one gray-box and one black-box round** rather than just the high-privilege one.

---

## Quick start

The source path is the main one: zero third-party dependencies, Python 3.8+, all verdict logic visible and editable.

```bash
# 1) Copy the minimal config and edit only target.base_url (all other fields have defaults)
copy config.minimal.json config.json        # Windows; use cp on macOS/Linux

# 2) Pre-flight check: see which modules will run/skip, no requests sent
python audit.py --check

# 3) Scan (reports and results go to reports/)
python audit.py
```

Prefer being prompted? Run `python audit.py init` — the wizard asks for target, platform type, and whether you have credentials, writes `config.json`, and starts scanning immediately.

`--check` is the entry point for "clean checking": it prints a config summary, identity state (anonymous/gray-box), optional dependency status, and **for every module whether it will execute, skip, or run empty — and why**. No requests are sent. After a real run, the report's "Untested capabilities" section also records anything missed due to link failures, circuit breaking, or missing docs — so you never mistake "not run" for "no issue".

> You can also double-click `run.bat`: it runs the Python source first and falls back to the bundled exe only if Python is absent.

---

## Modules (16 total)

13 are enabled by default; `cross_account` (needs two enterprise accounts), `schema_fuzz` (needs schemathesis) and `ext_wapiti` (needs wapiti3, must be explicitly added to `scan.modules`) are opt-in.

| Module | What it tests | Findings |
|---|---|---|
| `web_basics` | Security headers, CORS arbitrary Origin reflection, Swagger/Actuator exposure, open ports, frontend secrets | SEC-01–04 |
| `auth` | Captcha bypass on registration, weak-password registration, login failure lockout | AUTH-01/02 |
| `api_discovery` | Extract API paths from frontend JS, expand the API surface | DISC-01 |
| `swagger_cases` | Generate structured cases from Swagger/OpenAPI: methods, paths, params, bodies | SWG-01 |
| `api_probe` | admin/anonymous tri-state probing, anonymous evidence, sort-field SQLi, SSRF | API-01–04 |
| `method_auth` | GET/POST/PUT/DELETE/PATCH on the same path; find "GET blocked but write allowed" | AUTH-03 |
| `bypass` | **Bypass matrix**: read-only GET path variants (`/`, `.json`, `;.json`, `//`, `/./`, case) against anonymous-rejected endpoints; detects auth/router parsing mismatches | BYP-01 |
| `idor` | Two low-privilege accounts cross-read others' data + tenant-id switching, auto cleanup | IDOR-01/02 |
| `cross_account` | Two accounts from different enterprises cross-access, verify cross-org IDOR | IDOR-01 |
| `param_fuzz` | SQLi / XSS / command injection / traversal / SSTI, with baseline false-positive suppression | FUZZ-01+ |
| `session_security` | JWT payload and algorithm, token/Cookie invalidation after logout, concurrent login, CSRF | SESS-01–04 |
| `storage` | Anonymous bucket list/download/write boundary, presigned tri-state IDOR, extension allowlist, expiry | STOR-01–03 |
| `nuclei` | Known CVEs, exposed panels, tech fingerprints, misconfigurations (community templates) | NUC-01+ |
| `attack_path` | Real attack paths: file-endpoint traversal, same-family weak passwords, anonymous RPC, SMS flooding, user enumeration | AP-01–05 |
| `schema_fuzz` | **Optional**: schemathesis generates valid/invalid values from the OpenAPI schema to detect contract violations | SF-01+ |
| `ext_wapiti` | **Optional external engine**: invokes Wapiti3 for page/form-level SQLi / XSS / SSRF / XXE / redirect / CRLF coverage; opt-in and skipped when not installed | WAP-SQL / WAP-XSS etc. |

Additionally, a **defense validation matrix** (`core/defense.py`, no extra requests) classifies every attack/probe request by the defense action it triggered (401/403/429/login redirect, allowed 2xx, 5xx, not delivered), split by anonymous vs authenticated probes, and is rendered in both Markdown and HTML reports.

`swagger_cases` (reading OpenAPI docs and generating cases) is **not** an optional dependency — it is pure standard library and works out of the box. Do not confuse it with `schema_fuzz`.

**Capability boundary**: these modules cover configuration baseline, authentication, API surface, authorization, IDOR, injection, sessions, object storage, known vulnerabilities, and real attack-path reproduction — enough for routine pre-release security testing. They do **not** replace a full manual pentest: business-logic flaws, complete exploit chains, blind OOB scenarios, and multi-step stateful flows are out of scope.

---

## Configuration essentials

Minimal config (`config.minimal.json`) — copy it and edit only `base_url`:

```json
{
  "target": {
    "profile": "yudao",
    "base_url": "http://your-target:port",
    "username": "__anon_probe__",
    "password": ""
  },
  "scan": {
    "continue_without_login": true
  }
}
```

Key `target` fields:

| Field | Meaning | Default |
|---|---|---|
| `profile` | `yudao` or `generic` | `yudao` |
| `base_url` | Target address, no trailing slash | required |
| `tenant_id` / `tenant_header` | Tenant ID and header name; set header empty for non-tenant systems | `1` / `tenant-id` |
| `username` / `password` | Test account (not needed if `token` is set) | none |
| `token` | Static token; skips the login endpoint (SSO / custom signing) | empty |
| `session_mode` | `auto` / `token` / `cookie` | `auto` |
| `proxy` / `proxy_bypass` | Egress proxy and hosts that bypass it | empty / `127.0.0.1,localhost` |
| `login_path` / `login_method` / `login_format` | Login endpoint, method, body encoding | `/admin-api/system/auth/login` / `POST` / `json` |
| `token_path` / `auth_header` / `auth_scheme` | Token location in response, auth header name and scheme | auto / `Authorization` / `Bearer` |
| `api_prefix` | Common business API prefix | `/admin-api` |

Key `scan` fields:

| Field | Meaning | Default |
|---|---|---|
| `max_workers` | Concurrent threads (validated 1–4; 10 was observed to crash a yudao backend) | `2` |
| `interval` / `timeout` | Minimum request interval (s, >= 0.1) / per-request timeout (s) | `0.35` / `6` |
| `break_after` | Consecutive failures/5xx before circuit cooling (does not stop the round) | `5` |
| `continue_without_login` | Continue after login failure (**required for anonymous mode**) | `false` |
| `write_mode` | `false` = auto-cleanable probes only; `true` = real writes, logged in the report | `false` |
| `modules` | Modules to run (16 available) | 13 default |
| `api_limit` | Limit probed endpoints; `0` = all | `0` |

Every module section has an `enabled` switch. **`attack_path` has side effects** — `check_sms_bomb` really sends SMS, and `check_weak_password` / `check_user_enum` need interaction or can trigger rate limits. Disable them for anonymous testing (the minimal template already does).

---

## Where APIs come from

Three layers, all automatic:

1. **Swagger / OpenAPI docs** — parsed by `swagger_cases` into structured cases (pure stdlib).
2. **Frontend JS** — `api_discovery` extracts paths from JS bundles.
3. **Built-in list** — bundled yudao API list, extensible via `api_list_file`.

If the target disables Swagger, save its JSON locally and point `swagger_cases.swagger_file` at it, or rely on `api_discovery`.

---

## Output

Reports are written to `reports/`:

- `安全测试报告_<host>_<date>.md` — human-readable report with findings, evidence, remediation
- `安全测试报告_<host>_<date>.html` — **single-file offline visual dashboard** (same data, for briefings/reviews)
- `result_*.json` — machine-readable results (including `skipped_capabilities` and `optional_deps`)
- `_evidence/` — raw request/response evidence (append-only, de-duplicated)

The HTML report inlines all CSS, JS and SVG charts — no CDN, no external services, works offline and prints to PDF. It shows KPI cards (duration, requests, unique endpoints, cases, findings, risk score, test rounds, modules), a pre-check vs. actual-execution table sourced from the same static logic as `python audit.py --check` (planned module status and reasons compared against real evidence request counts, with deviations and resumed-run cases flagged), charts (risk levels, module load, status codes, verdict distribution, latency, multi-round trend), a searchable endpoint table, finding cards, and the untested-capabilities list. Every number is computed from real run data; counting conventions are stated on the page (paths, cases and requests are different units and must not be subtracted). Disable with `output.html_report = false`.

Read the **"Untested capabilities"** section carefully: entries there mean **not verified this round**, not "the target is safe".

---

## Self-test

A local mock yudao platform with deliberately planted vulnerabilities is included — no real targets touched:

```bash
python tests/test_judge.py          # 26 unit tests, zero dependencies
python tests/mock_server.py         # terminal 1: mock server
python audit.py --config tests/config.mock_full.json   # terminal 2: full scan
```

These are also run by GitHub Actions on every push and pull request.

---

## Legal use & security policy

See the [Legal use notice](#what-it-is-and-what-it-isnt) above and [SECURITY.md](SECURITY.md) for vulnerability reporting. In short: authorized systems only; default read-only; side-effect checks are explicit opt-in.

---

*For full configuration reference, generic-platform adaptation, OOB setup, FAQ, and troubleshooting, see the [Chinese README](README.md).*
