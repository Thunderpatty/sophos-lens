# Sophos Lens

A read-only analytics webapp over the [Sophos Central API](https://developer.sophos.com/).
It pulls live tenant data and presents it through **two lenses**:

### 📈 Lens 1 — Trend Analysis
Type history and what changed over time:
- Case volume over time, stacked by severity
- **"What Changed"** panel — last 7 days vs the prior 7 days, biggest movers across
  severity / type / status / MITRE tactic
- Type-history chart (case-type mix over time)
- MITRE ATT&CK tactic distribution, detection types, top detection rules
- Auto-generated trend headline

### 🎭 Lens 2 — Multi-Role Lens
The same tenant data, re-framed for three jobs — each view is built for one role and
deliberately *not* a fit for the others:
- **SOC Analyst** — open triage queue, critical/high backlog, top detection rules and
  MITRE tactics this week, mean time to resolve
- **CISO / Executive** — posture and risk direction: case volume week-over-week, MDR
  coverage, endpoint health, firewall fleet status, severity mix
- **IT Admin** — device hygiene: endpoint health breakdown, stopped agent services,
  tamper-protection gaps, firewall firmware spread, configuration surface

Each role gets KPIs **and** recommendations generated from the tenant's live data.

## Data sources

Pulls from across the Sophos product stack via the Central API:
cases, endpoints, firewalls, alerts, cloud-security profiles, SIEM events,
endpoint settings (tamper protection, exploit mitigation, blocked/allowed items,
web control), policies, endpoint groups, admins and roles.

## Architecture

- **Backend** — `app.py`, Flask. Authenticates with OAuth2 client credentials,
  fetches and caches tenant data in memory, computes all aggregations server-side,
  refreshes on a background timer. Read-only — it never writes to the tenant.
- **Frontend** — `static/index.html`, a single self-contained page (Chart.js from CDN,
  no build step).

## Run it

```bash
python3 -m venv .venv
.venv/bin/pip install flask requests
cp .env.example .env        # then fill in your Sophos Central API credentials
.venv/bin/python app.py     # serves on http://0.0.0.0:4100
```

Environment variables (all optional except credentials):

| var | default | meaning |
|-----|---------|---------|
| `SOPHOS_CLIENT_ID` / `SOPHOS_CLIENT_SECRET` | — | API credential (or put them in `.env`) |
| `PORT` | `4100` | listen port |
| `REFRESH_SECONDS` | `1800` | background refresh interval |

### Run as a service

A sample systemd user unit is in `deploy/sophos-lens.service`:

```bash
cp deploy/sophos-lens.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now sophos-lens.service
```

## Security

- Credentials live only in `.env`, which is gitignored. Nothing secret is committed.
- The API client is **read-only**; the app issues only `GET` requests.
