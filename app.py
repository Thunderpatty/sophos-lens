"""
Sophos Lens — read-only analytics webapp over the Sophos Central API.

Two lenses:
  1. Trend Analysis  — type history + what-changed deltas over time
  2. Multi-Role      — SOC Analyst / CISO / IT Admin views, each with
                       role-specific KPIs and recommendations

Read-only. Credentials load from ./.env (gitignored). Data is fetched once
on startup, cached in memory, and refreshed on a background timer.
"""

import os
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from flask import Flask, jsonify, send_from_directory

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
WHOAMI_URL = "https://api.central.sophos.com/whoami/v1"
PORT = int(os.getenv("PORT", "4100"))
REFRESH_SECONDS = int(os.getenv("REFRESH_SECONDS", "1800"))  # 30 min
CASE_HISTORY_DAYS = 120          # how far back to pull cases for trends
CASE_PAGE_CAP = 60               # safety cap on pagination (60 * 50 = 3000)


def load_env():
    env = {}
    p = Path(__file__).resolve().parent / ".env"
    if p.exists():
        for line in p.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    cid = os.getenv("SOPHOS_CLIENT_ID") or env.get("SOPHOS_CLIENT_ID")
    sec = os.getenv("SOPHOS_CLIENT_SECRET") or env.get("SOPHOS_CLIENT_SECRET")
    if not cid or not sec:
        raise RuntimeError("Missing SOPHOS_CLIENT_ID / SOPHOS_CLIENT_SECRET in .env")
    return cid, sec


# --------------------------------------------------------------------------
# Sophos Central client (read-only)
# --------------------------------------------------------------------------
class Sophos:
    def __init__(self, client_id, client_secret):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token = None
        self.tenant_id = None
        self.tenant_name = None
        self.api_host = None

    def authenticate(self):
        r = requests.post(
            TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "token",
            },
            timeout=30,
        )
        r.raise_for_status()
        self.token = r.json()["access_token"]

        w = requests.get(
            WHOAMI_URL,
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=30,
        )
        w.raise_for_status()
        info = w.json()
        self.tenant_id = info["id"]
        self.api_host = info["apiHosts"]["dataRegion"]

    @property
    def headers(self):
        return {
            "Authorization": f"Bearer {self.token}",
            "X-Tenant-ID": self.tenant_id,
            "Accept": "application/json",
        }

    def get(self, path, params=None):
        r = requests.get(
            self.api_host + path, headers=self.headers, params=params or {}, timeout=40
        )
        if r.status_code != 200:
            return None
        return r.json()

    def get_items(self, path, params=None):
        body = self.get(path, params)
        if not body:
            return []
        return body.get("items", []) if isinstance(body, dict) else []

    def get_cases(self, days):
        """Paginate cases newest-first, stopping past the history window."""
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        out = []
        page = 1
        while page <= CASE_PAGE_CAP:
            body = self.get(
                "/cases/v1/cases",
                {"pageSize": 50, "page": page, "sort": "createdAt:desc"},
            )
            if not body or "items" not in body:
                break
            items = body["items"]
            if not items:
                break
            out.extend(items)
            oldest = items[-1].get("createdAt", "")
            try:
                if datetime.fromisoformat(oldest.replace("Z", "+00:00")) < cutoff:
                    break
            except Exception:
                pass
            pages = body.get("pages", {})
            if pages.get("current", page) >= pages.get("total", page):
                break
            page += 1
        return out


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def parse_ts(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        return None


def day_key(dt):
    return dt.strftime("%Y-%m-%d")


def pct(n, d):
    return round(100.0 * n / d, 1) if d else 0.0


def delta_label(cur, prev):
    if prev == 0:
        return ("new" if cur else "flat"), cur
    diff = cur - prev
    return ("up" if diff > 0 else "down" if diff < 0 else "flat"), diff


# --------------------------------------------------------------------------
# Data collection
# --------------------------------------------------------------------------
def collect(api: Sophos):
    data = {}
    data["cases"] = api.get_cases(CASE_HISTORY_DAYS)
    data["alerts"] = api.get_items("/common/v1/alerts", {"pageSize": 100})
    data["endpoints"] = api.get_items("/endpoint/v1/endpoints", {"pageSize": 100, "pageTotal": "true"})
    data["firewalls"] = api.get_items("/firewall/v1/firewalls")
    data["profiles"] = api.get_items("/cloud-security/v1/profiles")
    data["siem_events"] = api.get_items("/siem/v1/events", {"limit": 1000})
    data["tamper"] = api.get("/endpoint/v1/settings/tamper-protection") or {}
    data["exploit_apps"] = api.get_items("/endpoint/v1/settings/exploit-mitigation/applications")
    data["blocked_items"] = api.get_items("/endpoint/v1/settings/blocked-items")
    data["allowed_items"] = api.get_items("/endpoint/v1/settings/allowed-items")
    data["web_local_sites"] = api.get_items("/endpoint/v1/settings/web-control/local-sites")
    data["policies"] = api.get_items("/endpoint/v1/policies", {"pageSize": 50})
    data["endpoint_groups"] = api.get_items("/endpoint/v1/endpoint-groups")
    data["admins"] = api.get_items("/common/v1/admins", {"pageSize": 100})
    data["roles"] = api.get_items("/common/v1/roles")
    return data


# --------------------------------------------------------------------------
# Lens 1 — Trend Analysis
# --------------------------------------------------------------------------
def build_trends(data):
    cases = data["cases"]
    now = datetime.now(timezone.utc)

    # ---- daily time series, split by dimension ----
    by_day = defaultdict(int)
    by_day_sev = defaultdict(lambda: defaultdict(int))
    by_day_type = defaultdict(lambda: defaultdict(int))
    sev_order = ["critical", "high", "medium", "low"]

    detection_types = Counter()
    mitre_tactics = Counter()
    detection_rules = Counter()
    statuses = Counter()
    managed_by = Counter()

    resolve_hours = []

    # window comparison: last 7d vs prior 7d
    w1_start = now - timedelta(days=7)
    w2_start = now - timedelta(days=14)
    w1 = defaultdict(Counter)   # dimension -> Counter
    w2 = defaultdict(Counter)

    for c in cases:
        created = parse_ts(c.get("createdAt"))
        if not created:
            continue
        dk = day_key(created)
        sev = (c.get("severity") or "unknown").lower()
        ctype = c.get("type") or "unknown"
        status = c.get("status") or "unknown"
        mby = c.get("managedBy") or "unknown"

        by_day[dk] += 1
        by_day_sev[dk][sev] += 1
        by_day_type[dk][ctype] += 1
        statuses[status] += 1
        managed_by[mby] += 1

        det = c.get("initialDetection") or {}
        dtype = det.get("type")
        if dtype:
            detection_types[dtype] += 1
        rule = det.get("detectionRule")
        if rule:
            detection_rules[rule] += 1
        for ma in det.get("mitreAttacks") or []:
            tname = (ma.get("tactic") or {}).get("name")
            if tname:
                mitre_tactics[tname] += 1

        resolved = parse_ts(c.get("resolvedAt"))
        if resolved and resolved >= created:
            resolve_hours.append((resolved - created).total_seconds() / 3600.0)

        # window buckets
        bucket = None
        if created >= w1_start:
            bucket = w1
        elif created >= w2_start:
            bucket = w2
        if bucket is not None:
            bucket["severity"][sev] += 1
            bucket["type"][ctype] += 1
            bucket["status"][status] += 1
            bucket["total"]["all"] += 1
            for ma in det.get("mitreAttacks") or []:
                tname = (ma.get("tactic") or {}).get("name")
                if tname:
                    bucket["mitre"][tname] += 1

    # ---- assemble ordered daily series (fill gaps) ----
    if by_day:
        all_days = sorted(by_day.keys())
        start = datetime.fromisoformat(all_days[0])
        end = datetime.fromisoformat(all_days[-1])
        labels = []
        d = start
        while d <= end:
            labels.append(day_key(d))
            d += timedelta(days=1)
    else:
        labels = []

    series_total = [by_day.get(l, 0) for l in labels]
    series_sev = {
        s: [by_day_sev.get(l, {}).get(s, 0) for l in labels] for s in sev_order
    }
    top_types = [t for t, _ in Counter(
        {k: sum(v.values()) for k, v in [(t, Counter()) for t in []]}
    ).most_common()]  # placeholder, replaced below
    type_totals = Counter()
    for l in labels:
        for t, n in by_day_type.get(l, {}).items():
            type_totals[t] += n
    top_type_names = [t for t, _ in type_totals.most_common(6)]
    series_type = {
        t: [by_day_type.get(l, {}).get(t, 0) for l in labels] for t in top_type_names
    }

    # ---- "what changed" — last 7d vs prior 7d ----
    changes = []
    for dim in ["total", "severity", "type", "status", "mitre"]:
        cur = w1[dim]
        prev = w2[dim]
        keys = set(cur) | set(prev)
        for k in keys:
            cv, pv = cur.get(k, 0), prev.get(k, 0)
            if cv == 0 and pv == 0:
                continue
            direction, diff = delta_label(cv, pv)
            if dim == "total":
                label = "Total cases"
            else:
                label = f"{dim.title()}: {k}"
            changes.append({
                "dimension": dim,
                "label": label,
                "current": cv,
                "previous": pv,
                "direction": direction,
                "delta": diff,
                "magnitude": abs(diff),
            })
    changes.sort(key=lambda x: x["magnitude"], reverse=True)
    top_changes = changes[:12]

    w1_total = w1["total"].get("all", 0)
    w2_total = w2["total"].get("all", 0)
    overall_dir, overall_delta = delta_label(w1_total, w2_total)

    # narrative headline
    if overall_dir == "up":
        headline = f"Case volume rising — {w1_total} in the last 7 days vs {w2_total} the week before (+{overall_delta})."
    elif overall_dir == "down":
        headline = f"Case volume falling — {w1_total} in the last 7 days vs {w2_total} the week before ({overall_delta})."
    else:
        headline = f"Case volume steady — {w1_total} cases in each of the last two weeks."

    avg_resolve = round(sum(resolve_hours) / len(resolve_hours), 1) if resolve_hours else None

    return {
        "headline": headline,
        "window": {
            "last7": w1_total,
            "prior7": w2_total,
            "direction": overall_dir,
            "delta": overall_delta,
        },
        "series": {
            "labels": labels,
            "total": series_total,
            "by_severity": series_sev,
            "by_type": series_type,
        },
        "what_changed": top_changes,
        "detection_types": detection_types.most_common(8),
        "mitre_tactics": mitre_tactics.most_common(10),
        "detection_rules": detection_rules.most_common(10),
        "statuses": statuses.most_common(),
        "managed_by": managed_by.most_common(),
        "avg_resolve_hours": avg_resolve,
        "total_cases_window": len(cases),
        "history_days": CASE_HISTORY_DAYS,
    }


# --------------------------------------------------------------------------
# Lens 2 — Multi-Role
# --------------------------------------------------------------------------
def build_roles(data):
    cases = data["cases"]
    endpoints = data["endpoints"]
    firewalls = data["firewalls"]
    alerts = data["alerts"]
    now = datetime.now(timezone.utc)
    last7 = now - timedelta(days=7)
    last1 = now - timedelta(days=1)

    open_states = {"new", "inprogress", "in_progress", "open", "onhold", "on_hold"}

    open_cases = [c for c in cases if (c.get("status") or "").lower().replace(" ", "") in
                  {s.replace("_", "") for s in open_states}]
    crit_high = [c for c in cases if (c.get("severity") or "").lower() in ("critical", "high")]
    crit_high_open = [c for c in open_cases if (c.get("severity") or "").lower() in ("critical", "high")]
    new_today = [c for c in cases if (parse_ts(c.get("createdAt")) or now) >= last1]
    new_7d = [c for c in cases if (parse_ts(c.get("createdAt")) or now) >= last7]

    # resolve times
    resolve_hours = []
    for c in cases:
        cr, rs = parse_ts(c.get("createdAt")), parse_ts(c.get("resolvedAt"))
        if cr and rs and rs >= cr:
            resolve_hours.append((rs - cr).total_seconds() / 3600.0)
    mttr = round(sum(resolve_hours) / len(resolve_hours), 1) if resolve_hours else None

    # detection rule + mitre frequency (last 7d)
    rule_freq = Counter()
    mitre_freq = Counter()
    for c in new_7d:
        det = c.get("initialDetection") or {}
        if det.get("detectionRule"):
            rule_freq[det["detectionRule"]] += 1
        for ma in det.get("mitreAttacks") or []:
            tname = (ma.get("tactic") or {}).get("name")
            if tname:
                mitre_freq[tname] += 1

    # ---- endpoint posture ----
    ep_total = len(endpoints)
    ep_health = Counter()
    ep_bad_services = []
    ep_tamper_off = []
    ep_mdr = 0
    for e in endpoints:
        overall = ((e.get("health") or {}).get("overall") or "unknown")
        ep_health[overall] += 1
        if e.get("mdrManaged"):
            ep_mdr += 1
        if e.get("tamperProtectionSupported") and not e.get("tamperProtectionEnabled"):
            ep_tamper_off.append(e.get("hostname", "unknown"))
        svc = ((e.get("health") or {}).get("services") or {}).get("serviceDetails") or []
        down = [s["name"] for s in svc if s.get("status") != "running"]
        if down:
            ep_bad_services.append({"hostname": e.get("hostname"), "down": down})

    # ---- firewall posture ----
    fw_total = len(firewalls)
    fw_connected = sum(1 for f in firewalls if (f.get("status") or {}).get("connected"))
    fw_firmware = Counter(f.get("firmwareVersion", "unknown") for f in firewalls)

    # ---- alerts by product ----
    alert_products = Counter(a.get("product", "unknown") for a in alerts)
    alert_sev = Counter(a.get("severity", "unknown") for a in alerts)

    # ===================== SOC ANALYST =====================
    soc = {
        "title": "SOC Analyst",
        "tagline": "Triage queue, detection signal, and what to work next",
        "kpis": [
            {"label": "Open cases", "value": len(open_cases)},
            {"label": "Open critical / high", "value": len(crit_high_open), "alert": len(crit_high_open) > 0},
            {"label": "New in last 24h", "value": len(new_today)},
            {"label": "Mean time to resolve (hrs)", "value": mttr if mttr is not None else "—"},
        ],
        "tables": {
            "top_detection_rules_7d": rule_freq.most_common(8),
            "top_mitre_tactics_7d": mitre_freq.most_common(8),
        },
        "queue": sorted(
            [
                {
                    "id": c.get("id"),
                    "name": c.get("name"),
                    "severity": c.get("severity"),
                    "status": c.get("status"),
                    "createdAt": c.get("createdAt"),
                }
                for c in crit_high_open
            ],
            key=lambda x: x.get("createdAt", ""),
            reverse=True,
        )[:10],
        "recommendations": [],
    }
    if crit_high_open:
        soc["recommendations"].append(
            f"Prioritise the {len(crit_high_open)} open critical/high case(s) — these are unresolved and carry the most risk."
        )
    if rule_freq:
        noisy_rule, noisy_n = rule_freq.most_common(1)[0]
        if noisy_n >= 3:
            soc["recommendations"].append(
                f"Detection rule '{noisy_rule}' fired {noisy_n}x in 7 days — review for tuning or a bulk-handling playbook."
            )
    if mttr is not None and mttr > 24:
        soc["recommendations"].append(
            f"Mean time to resolve is {mttr}h — consider triage automation; anything over 24h lets attackers dwell."
        )
    if mitre_freq:
        top_tactic = mitre_freq.most_common(1)[0][0]
        soc["recommendations"].append(
            f"'{top_tactic}' is the most common MITRE tactic this week — build/refresh a response runbook for it."
        )
    if not soc["recommendations"]:
        soc["recommendations"].append("Queue is healthy — no open critical/high cases. Use the lull to tune noisy rules.")

    # ===================== CISO / EXEC =====================
    sev_mix = Counter((c.get("severity") or "unknown").lower() for c in cases)
    sev_total = sum(sev_mix.values()) or 1
    mdr_cov = pct(ep_mdr, ep_total)
    health_good = pct(ep_health.get("good", 0), ep_total)
    fw_cov = pct(fw_connected, fw_total)

    # week over week
    w1n = len(new_7d)
    w2n = len([c for c in cases if last7 - timedelta(days=7) <= (parse_ts(c.get("createdAt")) or now) < last7])
    wow_dir, wow_delta = delta_label(w1n, w2n)

    ciso = {
        "title": "CISO / Executive",
        "tagline": "Posture, risk direction, and where to invest",
        "kpis": [
            {"label": "Cases this week", "value": w1n,
             "trend": wow_dir, "trend_value": wow_delta},
            {"label": "MDR coverage", "value": f"{mdr_cov}%", "alert": mdr_cov < 100},
            {"label": "Endpoint health (good)", "value": f"{health_good}%", "alert": health_good < 90},
            {"label": "Firewall fleet online", "value": f"{fw_cov}%", "alert": fw_cov < 100},
        ],
        "severity_mix": [
            {"severity": s, "count": sev_mix.get(s, 0), "pct": pct(sev_mix.get(s, 0), sev_total)}
            for s in ["critical", "high", "medium", "low"]
        ],
        "posture": {
            "endpoints": ep_total,
            "mdr_managed": ep_mdr,
            "firewalls": fw_total,
            "firewalls_connected": fw_connected,
            "admins": len(data["admins"]),
            "cloud_profiles": len(data["profiles"]),
        },
        "recommendations": [],
    }
    if wow_dir == "up":
        ciso["recommendations"].append(
            f"Case volume is up {wow_delta} week-over-week ({w2n} → {w1n}). Brief leadership and confirm SOC capacity is keeping pace."
        )
    elif wow_dir == "down":
        ciso["recommendations"].append(
            f"Case volume fell {abs(wow_delta)} week-over-week ({w2n} → {w1n}) — a positive signal worth reporting upward."
        )
    if mdr_cov < 100:
        ciso["recommendations"].append(
            f"MDR coverage is {mdr_cov}% — {ep_total - ep_mdr} endpoint(s) outside managed detection. Close the gap; unmanaged hosts are blind spots."
        )
    crit_pct = pct(sev_mix.get("critical", 0) + sev_mix.get("high", 0), sev_total)
    ciso["recommendations"].append(
        f"{crit_pct}% of cases are high/critical severity — {'elevated, justify continued SOC investment' if crit_pct > 25 else 'within a healthy band'}."
    )
    if fw_cov < 100:
        ciso["recommendations"].append(
            f"{fw_total - fw_connected} firewall(s) not reporting — perimeter visibility gap, escalate to network team."
        )
    if not ciso["recommendations"]:
        ciso["recommendations"].append("Posture is strong across coverage, health, and trend — maintain current investment.")

    # ===================== IT ADMIN =====================
    admin = {
        "title": "IT Admin",
        "tagline": "Device hygiene, agent health, and config drift",
        "kpis": [
            {"label": "Endpoints managed", "value": ep_total},
            {"label": "Health issues", "value": ep_total - ep_health.get("good", 0),
             "alert": (ep_total - ep_health.get("good", 0)) > 0},
            {"label": "Tamper protection off", "value": len(ep_tamper_off),
             "alert": len(ep_tamper_off) > 0},
            {"label": "Services not running", "value": len(ep_bad_services),
             "alert": len(ep_bad_services) > 0},
        ],
        "endpoint_health": ep_health.most_common(),
        "service_issues": ep_bad_services,
        "tamper_off_hosts": ep_tamper_off,
        "firewall_firmware": fw_firmware.most_common(),
        "config": {
            "exploit_mitigation_apps": len(data["exploit_apps"]),
            "blocked_items": len(data["blocked_items"]),
            "allowed_items": len(data["allowed_items"]),
            "web_control_local_sites": len(data["web_local_sites"]),
            "policies": len(data["policies"]),
            "endpoint_groups": len(data["endpoint_groups"]),
        },
        "recommendations": [],
    }
    if ep_bad_services:
        hosts = ", ".join(s["hostname"] for s in ep_bad_services[:3])
        admin["recommendations"].append(
            f"{len(ep_bad_services)} endpoint(s) have a Sophos service stopped ({hosts}…) — restart the agent or reinstall; protection is degraded."
        )
    if ep_tamper_off:
        admin["recommendations"].append(
            f"Tamper protection is off on {len(ep_tamper_off)} supported endpoint(s) — enable it so malware can't disable the agent."
        )
    bad_health = ep_total - ep_health.get("good", 0)
    if bad_health:
        admin["recommendations"].append(
            f"{bad_health} endpoint(s) not reporting 'good' health — work the health list before it becomes an incident."
        )
    if len(fw_firmware) > 1:
        admin["recommendations"].append(
            f"Firewalls run {len(fw_firmware)} different firmware versions — standardise to reduce config drift and patch gaps."
        )
    if len(data["allowed_items"]) > 0:
        admin["recommendations"].append(
            f"{len(data['allowed_items'])} global allow-list exception(s) in place — review periodically; stale exceptions become attack paths."
        )
    if not admin["recommendations"]:
        admin["recommendations"].append("Fleet hygiene is clean — all agents healthy, tamper protection on, firmware consistent.")

    return {"soc": soc, "ciso": ciso, "admin": admin}


# --------------------------------------------------------------------------
# Cache + background refresh
# --------------------------------------------------------------------------
CACHE = {"status": "starting", "payload": None, "updated_at": None, "error": None}
_lock = threading.Lock()


def refresh():
    global CACHE
    try:
        cid, sec = load_env()
        api = Sophos(cid, sec)
        api.authenticate()
        raw = collect(api)
        payload = {
            "tenant": {"id": api.tenant_id, "region": api.api_host.split("//")[1].split(".")[0]},
            "counts": {
                "cases_window": len(raw["cases"]),
                "endpoints": len(raw["endpoints"]),
                "firewalls": len(raw["firewalls"]),
                "alerts": len(raw["alerts"]),
                "siem_events": len(raw["siem_events"]),
                "cloud_profiles": len(raw["profiles"]),
                "admins": len(raw["admins"]),
                "roles": len(raw["roles"]),
            },
            "trends": build_trends(raw),
            "roles": build_roles(raw),
        }
        with _lock:
            CACHE = {
                "status": "ok",
                "payload": payload,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "error": None,
            }
        print(f"[refresh] ok — {len(raw['cases'])} cases, {len(raw['endpoints'])} endpoints")
    except Exception as e:
        with _lock:
            CACHE["status"] = "error"
            CACHE["error"] = str(e)
        print(f"[refresh] ERROR: {e}")


def refresh_loop():
    while True:
        time.sleep(REFRESH_SECONDS)
        refresh()


# --------------------------------------------------------------------------
# Flask
# --------------------------------------------------------------------------
app = Flask(__name__, static_folder="static")


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/api/data")
def api_data():
    with _lock:
        c = dict(CACHE)
    return jsonify(c)


@app.route("/api/refresh", methods=["POST", "GET"])
def api_refresh():
    refresh()
    with _lock:
        return jsonify({"status": CACHE["status"], "updated_at": CACHE["updated_at"]})


@app.route("/healthz")
def healthz():
    return jsonify({"status": CACHE["status"], "updated_at": CACHE["updated_at"]})


if __name__ == "__main__":
    refresh()  # initial synchronous load
    threading.Thread(target=refresh_loop, daemon=True).start()
    app.run(host="0.0.0.0", port=PORT)
