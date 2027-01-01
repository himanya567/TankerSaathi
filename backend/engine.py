"""Core TankerSaathi dispatch, routing, security & benchmark engine backed by SQLite."""

from __future__ import annotations

import hashlib
import heapq
import json
import random
import sqlite3
from typing import Any

GENESIS_HASH = "0" * 64
UNREGISTERED_PHONE = "+91 90000-0099"
OTP_TTL_MIN = 45
SLA_ESCALATE_MIN = 120
UNDO_WINDOW_MIN = 10

NODES: dict[str, dict[str, Any]] = {
    "D1": {"id": "D1", "type": "depot",    "civic": "North Depot",    "dune": "Cistern North"},
    "D2": {"id": "D2", "type": "depot",    "civic": "South Depot",    "dune": "Cistern Prime"},
    "J1": {"id": "J1", "type": "junction", "civic": "Ring Jct",       "dune": "Basin Pass"},
    "J2": {"id": "J2", "type": "junction", "civic": "Canal Xing",     "dune": "Ridge Gate"},
    "Z1": {"id": "Z1", "type": "zone",     "civic": "Seelampur A",    "dune": "Sietch Tabr"},
    "Z2": {"id": "Z2", "type": "zone",     "civic": "Hospital Ward",  "dune": "Imperial Med-Bay"},
    "Z3": {"id": "Z3", "type": "zone",     "civic": "School Cluster", "dune": "Schola District"},
    "Z4": {"id": "Z4", "type": "zone",     "civic": "Loni East",      "dune": "Red Wall Sietch"},
    "Z5": {"id": "Z5", "type": "zone",     "civic": "Shastri Nagar",  "dune": "Sietch Jacurutu"},
    "Z6": {"id": "Z6", "type": "zone",     "civic": "Canal Colony",   "dune": "Deep Basin"},
    "Z7": {"id": "Z7", "type": "zone",     "civic": "Nand Nagri C",   "dune": "Erg Outpost"},
    "Z8": {"id": "Z8", "type": "zone",     "civic": "Central Market", "dune": "Arrakeen Hub"},
}

ROAD_EDGES: list[dict[str, Any]] = [
    {"a": "D1", "b": "Z1", "w": 5},
    {"a": "D1", "b": "J1", "w": 6},
    {"a": "D1", "b": "Z4", "w": 8},
    {"a": "Z1", "b": "Z2", "w": 6},
    {"a": "Z1", "b": "J1", "w": 4, "maxL": 10000},
    {"a": "Z2", "b": "Z8", "w": 5},
    {"a": "Z2", "b": "Z3", "w": 6},
    {"a": "Z3", "b": "J2", "w": 6},
    {"a": "Z3", "b": "Z7", "w": 5},
    {"a": "J1", "b": "Z8", "w": 4},
    {"a": "J1", "b": "Z4", "w": 5},
    {"a": "J1", "b": "Z5", "w": 6},
    {"a": "Z8", "b": "J2", "w": 4},
    {"a": "Z8", "b": "Z5", "w": 6},
    {"a": "Z4", "b": "Z5", "w": 7, "maxL": 10000},
    {"a": "Z5", "b": "Z6", "w": 6},
    {"a": "Z6", "b": "J2", "w": 4},
    {"a": "Z6", "b": "D2", "w": 6},
    {"a": "J2", "b": "Z7", "w": 5},
    {"a": "J2", "b": "D2", "w": 7},
    {"a": "Z7", "b": "D2", "w": 5},
]

ADJ: dict[str, list[dict[str, Any]]] = {nid: [] for nid in NODES}
for _e in ROAD_EDGES:
    ADJ[_e["a"]].append({"to": _e["b"], "w": _e["w"], "maxL": _e.get("maxL")})
    ADJ[_e["b"]].append({"to": _e["a"], "w": _e["w"], "maxL": _e.get("maxL")})

BENCH_SCENARIOS: dict[str, dict[str, Any]] = {
    "heatwave": {
        "title": "Heatwave Surge + School Peak (6 Events)",
        "roadMap": [],
        "events": [
            {"t": 0, "z": "Z6", "type": "low"},
            {"t": 5, "z": "Z4", "type": "critical"},
            {"t": 10, "z": "Z2", "type": "critical"},
            {"t": 12, "z": "Z3", "type": "critical"},
            {"t": 18, "z": "Z1", "type": "critical"},
            {"t": 22, "z": "Z5", "type": "low"},
        ],
    },
    "hospital_block": {
        "title": "Hospital Emergency + Road Slowdown & Narrow Lane",
        "roadMap": [["J1", "Z8", "blocked"], ["Z2", "Z8", "slow"], ["D1", "Z1", "slow"]],
        "events": [
            {"t": 0, "z": "Z4", "type": "low"},
            {"t": 2, "z": "Z5", "type": "critical"},
            {"t": 4, "z": "Z2", "type": "critical"},
            {"t": 6, "z": "Z7", "type": "critical"},
            {"t": 8, "z": "Z8", "type": "critical"},
        ],
    },
    "spam_ghost": {
        "title": "Duplicate Spam + Post-Drop False Call + Ghost Tanker",
        "roadMap": [["J1", "Z8", "blocked"]],
        "events": [
            {"t": 0, "z": "Z1", "type": "critical", "ghost": True},
            {"t": 3, "z": "Z1", "type": "critical", "dup": True},
            {"t": 5, "z": "Z8", "type": "critical", "fraud": True},
            {"t": 7, "z": "Z2", "type": "critical"},
            {"t": 10, "z": "Z5", "type": "low"},
        ],
    },
}


# -------------------------------------------------------------------------
# Pure helpers
# -------------------------------------------------------------------------
def edge_key(a: str, b: str) -> str:
    return f"{a}|{b}" if a < b else f"{b}|{a}"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def entry_hash(entry: dict[str, Any]) -> str:
    payload = f"{entry['idx']}|{entry['t']}|{entry['actor']}|{entry['text']}|{entry['prevHash']}"
    return sha256_hex(payload)


def verify_chain_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    prev = GENESIS_HASH
    for e in rows:
        if e["prevHash"] != prev:
            return {"valid": False, "brokenIdx": e["idx"], "reason": "prevHash mismatch"}
        if e["hash"] != entry_hash(e):
            return {"valid": False, "brokenIdx": e["idx"], "reason": "payload altered (SHA-256 mismatch)"}
        prev = e["hash"]
    return {"valid": True, "brokenIdx": None, "count": len(rows)}


def get_demand_multiplier(z: dict[str, Any] | None, sim_min: int, heatwave: bool) -> dict[str, Any]:
    total = 9 * 60 + sim_min
    hour = ((total % 1440) + 1440) % 1440 // 60
    m = 1.0
    reason = "Normal"
    if 6 <= hour < 10:
        m, reason = 1.25, "Morning Peak"
    elif 17 <= hour < 21:
        m, reason = 1.20, "Evening Peak"
    elif hour >= 22 or hour < 5:
        m, reason = 0.65, "Night"
    if z and z.get("school") and 8 <= hour < 14:
        m += 0.25
        reason += " + School"
    if heatwave:
        m *= 1.35
        reason += " + Heatwave"
    return {"mult": round(m, 2), "reason": reason}


def hours_to_empty(z: dict[str, Any], sim_min: int, heatwave: bool) -> float:
    rem_l = z["capacityL"] * (z["reservePct"] / 100.0)
    if rem_l <= 0:
        return 0.0
    step_h = 0.25
    t = 0.0
    while t < 48.0:
        mult = get_demand_multiplier(z, int(sim_min + t * 60), heatwave)["mult"]
        drain = z["burnLph"] * mult * step_h
        if rem_l <= drain:
            return round(t + (rem_l / drain) * step_h, 2)
        rem_l -= drain
        t += step_h
    return 48.0


def calc_priority_score(z: dict[str, Any], sim_min: int, heatwave: bool) -> dict[str, Any]:
    hrs_left = hours_to_empty(z, sim_min, heatwave)
    if z["status"] == "ok" and hrs_left > 4 and not z["pendingVerify"]:
        return {"total": 0, "slaEscalated": False, "waitMin": 0, "breakdown": "Sufficient reserve"}
    status_base = 50 if z["status"] == "critical" else (28 if z["status"] == "low" else 10)
    facility_pts = (24 if z["hospital"] else 0) + (12 if z["school"] else 0)
    hh_pts = min(18, round(z["households"] / 14))
    wait_min = max(0, sim_min - z["reportTimeMin"]) if z["reportTimeMin"] is not None else 0
    wait_pts = round(wait_min * 0.45)
    sla_escalated = wait_min >= SLA_ESCALATE_MIN
    sla_bonus = 35 if sla_escalated else 0
    shortage_pts = 15 if hrs_left < 1 else (9 if hrs_left < 2.5 else (4 if hrs_left < 5 else 0))
    total = status_base + facility_pts + hh_pts + wait_pts + sla_bonus + shortage_pts
    return {
        "total": total,
        "slaEscalated": sla_escalated,
        "waitMin": wait_min,
        "breakdown": (
            f"Status {status_base} + Fac {facility_pts} + HH {hh_pts} + Wait {wait_pts}"
            f"{' + SLA 35' if sla_escalated else ''} + Short {shortage_pts}"
        ),
    }


def dijkstra(
    start_id: str,
    end_id: str,
    road_states: dict[str, str],
    tanker_cap_l: int = 0,
    ignore_constraints: bool = False,
) -> dict[str, Any]:
    time_dist = {k: float("inf") for k in ADJ}
    km_dist = {k: float("inf") for k in ADJ}
    prev: dict[str, str] = {}
    time_dist[start_id] = 0.0
    km_dist[start_id] = 0.0
    pq: list[tuple[float, str]] = [(0.0, start_id)]

    while pq:
        best, u = heapq.heappop(pq)
        if best > time_dist[u]:
            continue
        if u == end_id:
            break
        for edge in ADJ.get(u, []):
            k = edge_key(u, edge["to"])
            st = road_states.get(k, "open")
            if st == "blocked":
                continue
            if not ignore_constraints and edge.get("maxL") and tanker_cap_l > edge["maxL"]:
                continue
            mult = 2.0 if (not ignore_constraints and st == "slow") else 1.0
            alt = best + edge["w"] * 2 * mult
            if alt < time_dist[edge["to"]]:
                time_dist[edge["to"]] = alt
                km_dist[edge["to"]] = km_dist[u] + edge["w"]
                prev[edge["to"]] = u
                heapq.heappush(pq, (alt, edge["to"]))

    if time_dist[end_id] == float("inf"):
        return {"path": [], "distanceKm": None, "etaMin": None, "reachable": False}

    path = []
    cur: str | None = end_id
    while cur is not None:
        path.insert(0, cur)
        cur = prev.get(cur)
    return {"path": path, "distanceKm": km_dist[end_id], "etaMin": round(time_dist[end_id]), "reachable": True}


def node_name(nid: str, skin: str = "civic") -> str:
    n = NODES.get(nid)
    return (n["dune"] if skin == "dune" else n["civic"]) if n else nid


# -------------------------------------------------------------------------
# Meta helpers
# -------------------------------------------------------------------------
def _get_meta(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def _set_meta(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value)),
    )


def _next_seq(conn: sqlite3.Connection) -> int:
    seq = int(_get_meta(conn, "deliverySeq", 100)) + 1
    _set_meta(conn, "deliverySeq", seq)
    return seq


def _append_audit(conn: sqlite3.Connection, sim_min: int, actor: str, text: str) -> None:
    last = conn.execute("SELECT idx, hash FROM audit_log ORDER BY idx DESC LIMIT 1").fetchone()
    idx = (last["idx"] + 1) if last else 1
    prev_hash = last["hash"] if last else GENESIS_HASH
    entry = {"idx": idx, "t": sim_min, "actor": actor, "text": text, "prevHash": prev_hash}
    entry["hash"] = entry_hash(entry)
    conn.execute(
        "INSERT INTO audit_log (idx, t, actor, text, prevHash, hash) VALUES (?, ?, ?, ?, ?, ?)",
        (entry["idx"], entry["t"], entry["actor"], entry["text"], entry["prevHash"], entry["hash"]),
    )


def _road_states_dict(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT edgeKey, state FROM road_states").fetchall()
    return {r["edgeKey"]: r["state"] for r in rows}


def _zone_row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "households": r["households"],
        "hospital": bool(r["hospital"]),
        "school": bool(r["school"]),
        "status": r["status"],
        "reservePct": r["reservePct"],
        "capacityL": r["capacityL"],
        "burnLph": r["burnLph"],
        "lastDeliveryMin": r["lastDeliveryMin"],
        "lastDeliveredL": r["lastDeliveredL"],
        "reportTimeMin": r["reportTimeMin"],
        "pendingVerify": bool(r["pendingVerify"]),
        "leakSuspect": bool(r["leakSuspect"]),
        "lastReportByPhone": json.loads(r["lastReportByPhone"]) if r["lastReportByPhone"] else None,
        "activeHouseholds": json.loads(r["activeHouseholds"]),
    }


def _tanker_row_to_dict(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "duneName": r["duneName"],
        "nodeId": r["nodeId"],
        "capacityL": r["capacityL"],
        "loadL": r["loadL"],
        "status": r["status"],
        "targetZoneId": r["targetZoneId"],
        "route": json.loads(r["route"]),
        "routeStep": r["routeStep"],
        "etaMin": r["etaMin"],
        "distanceKm": r["distanceKm"],
        "refilling": bool(r["refilling"]),
    }


def _seed_zones() -> list[dict[str, Any]]:
    return [
        {"id": "Z1", "households": 180, "hospital": 0, "school": 0, "status": "critical", "reservePct": 8,  "capacityL": 18000, "burnLph": 1450, "lastDeliveryMin": -640, "lastDeliveredL": 10000, "reportTimeMin": -52,  "active": ["HH-101"]},
        {"id": "Z2", "households": 120, "hospital": 1, "school": 0, "status": "low",      "reservePct": 26, "capacityL": 24000, "burnLph": 2600, "lastDeliveryMin": -410, "lastDeliveredL": 12000, "reportTimeMin": -28,  "active": ["HH-204"]},
        {"id": "Z3", "households": 150, "hospital": 0, "school": 1, "status": "ok",       "reservePct": 78, "capacityL": 16000, "burnLph": 1100, "lastDeliveryMin": -95,  "lastDeliveredL": 10000, "reportTimeMin": None, "active": []},
        {"id": "Z4", "households": 210, "hospital": 0, "school": 0, "status": "low",      "reservePct": 31, "capacityL": 20000, "burnLph": 1500, "lastDeliveryMin": -390, "lastDeliveredL": 10000, "reportTimeMin": -135, "active": ["HH-412"]},
        {"id": "Z5", "households": 160, "hospital": 0, "school": 0, "status": "critical", "reservePct": 12, "capacityL": 16000, "burnLph": 1300, "lastDeliveryMin": -560, "lastDeliveredL": 10000, "reportTimeMin": -19,  "active": ["HH-509"]},
        {"id": "Z6", "households": 95,  "hospital": 0, "school": 0, "status": "ok",       "reservePct": 84, "capacityL": 12000, "burnLph": 750,  "lastDeliveryMin": -60,  "lastDeliveredL": 8000,  "reportTimeMin": None, "active": []},
        {"id": "Z7", "households": 140, "hospital": 0, "school": 1, "status": "low",      "reservePct": 36, "capacityL": 15000, "burnLph": 1250, "lastDeliveryMin": -320, "lastDeliveredL": 10000, "reportTimeMin": -14,  "active": ["HH-703"]},
        {"id": "Z8", "households": 110, "hospital": 0, "school": 0, "status": "ok",       "reservePct": 91, "capacityL": 14000, "burnLph": 900,  "lastDeliveryMin": -5,   "lastDeliveredL": 10000, "reportTimeMin": None, "active": []},
    ]


def ensure_seeded(conn: sqlite3.Connection) -> None:
    count = conn.execute("SELECT COUNT(*) FROM zones").fetchone()[0]
    if count == 0:
        reset_db(conn)


def reset_db(conn: sqlite3.Connection) -> dict[str, Any]:
    for tbl in ("meta", "zones", "households", "tankers", "deliveries", "road_states", "flags", "audit_log"):
        conn.execute(f"DELETE FROM {tbl}")

    for z in _seed_zones():
        conn.execute(
            """INSERT INTO zones (
                id, households, hospital, school, status, reservePct, capacityL, burnLph,
                lastDeliveryMin, lastDeliveredL, reportTimeMin, pendingVerify, leakSuspect,
                lastReportByPhone, activeHouseholds
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, ?)""",
            (
                z["id"], z["households"], z["hospital"], z["school"], z["status"],
                z["reservePct"], z["capacityL"], z["burnLph"], z["lastDeliveryMin"],
                z["lastDeliveredL"], z["reportTimeMin"], json.dumps(z["active"]),
            ),
        )

    households = [
        ("HH-101", "Z1", "Block A, House 12", ["+91 98101-1101", "+91 98101-1102"]),
        ("HH-204", "Z2", "Ward Duty Desk", ["+91 98204-2201"]),
        ("HH-308", "Z3", "School Gate Office", ["+91 98308-3301"]),
        ("HH-412", "Z4", "East Lane #44", ["+91 98412-4401", "+91 98412-4402"]),
        ("HH-509", "Z5", "Shastri Row #9", ["+91 98509-5501"]),
        ("HH-602", "Z6", "Canal House #7", ["+91 98602-6601"]),
        ("HH-703", "Z7", "Sector C, #19", ["+91 98703-7701"]),
        ("HH-801", "Z8", "Market Shop #3 (5m post-drop)", ["+91 98801-8801"]),
    ]
    for hid, zid, lbl, phones in households:
        conn.execute("INSERT INTO households (id, zoneId, label, phones) VALUES (?, ?, ?, ?)", (hid, zid, lbl, json.dumps(phones)))

    tankers = [
        ("T-01", "WC-01", "D1", 10000, 10000),
        ("T-02", "WC-02", "D2", 12000, 12000),
        ("T-03", "WC-03", "J1", 8000, 8000),
    ]
    for tid, dname, nid, cap, load in tankers:
        conn.execute(
            """INSERT INTO tankers (id, duneName, nodeId, capacityL, loadL, status, targetZoneId, route, routeStep, etaMin, distanceKm, refilling)
               VALUES (?, ?, ?, ?, ?, 'idle', NULL, '[]', 0, 0, 0, 0)""",
            (tid, dname, nid, cap, load),
        )

    conn.execute("INSERT INTO road_states (edgeKey, state) VALUES (?, 'blocked')", (edge_key("J1", "Z8"),))
    conn.execute("INSERT INTO road_states (edgeKey, state) VALUES (?, 'slow')", (edge_key("Z2", "Z8"),))

    _set_meta(conn, "simMin", 0)
    _set_meta(conn, "heatwave", False)
    _set_meta(conn, "deliverySeq", 100)
    _set_meta(conn, "usedOtpCodes", [])
    _set_meta(conn, "phoneCallHistory", {})
    _set_meta(conn, "stats", {"duplicatesBlocked": 0, "misuseCaught": 0, "leaksFlagged": 0, "replaysBlocked": 0})
    _set_meta(conn, "lastDijkstraDebug", None)
    _set_meta(conn, "auditBackupSnapshot", None)
    _set_meta(conn, "jal", {"dirtyHomes": [], "closedValves": [], "linkedZoneId": "Z1"})

    seeds = [
        (-52, "IVR", "Seelampur A (HH-101) pressed 1 (Finished)."),
        (-28, "IVR", "Hospital Ward (HH-204) pressed 2 (Low)."),
        (-19, "IVR", "Shastri Nagar (HH-509) pressed 1 (Finished)."),
        (-5, "OTP Verified", "Central Market verified 10,000 L drop (OTP #4129)."),
    ]
    for t, actor, txt in seeds:
        _append_audit(conn, t, actor, txt)

    conn.commit()
    return get_full_state(conn)


def _household_lookup(conn: sqlite3.Connection) -> tuple[dict[str, str], dict[str, dict[str, Any]]]:
    p2h: dict[str, str] = {}
    by_id: dict[str, dict[str, Any]] = {}
    for r in conn.execute("SELECT id, zoneId, label, phones FROM households").fetchall():
        phones = json.loads(r["phones"])
        hh = {"id": r["id"], "zoneId": r["zoneId"], "label": r["label"], "phones": phones}
        by_id[r["id"]] = hh
        for p in phones:
            p2h[p] = r["id"]
    return p2h, by_id


def _priority_sorted(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    sim_min = int(_get_meta(conn, "simMin", 0))
    heatwave = bool(_get_meta(conn, "heatwave", False))
    heap: list[tuple[int, str, dict[str, Any]]] = []
    for r in conn.execute("SELECT * FROM zones").fetchall():
        z = _zone_row_to_dict(r)
        if z["status"] != "ok" or hours_to_empty(z, sim_min, heatwave) <= 4:
            p = calc_priority_score(z, sim_min, heatwave)
            heapq.heappush(heap, (-p["total"], z["id"], p))
    out = []
    while heap:
        neg_s, zid, details = heapq.heappop(heap)
        out.append({"zoneId": zid, "score": -neg_s, "details": details})
    return out


def get_full_state(conn: sqlite3.Connection) -> dict[str, Any]:
    zones_rows = conn.execute("SELECT * FROM zones ORDER BY id ASC").fetchall()
    zones = []
    zone_active = []
    for r in zones_rows:
        zd = _zone_row_to_dict(r)
        active = zd.pop("activeHouseholds")
        zones.append(zd)
        zone_active.append([zd["id"], active])

    households = [
        {"id": r["id"], "zoneId": r["zoneId"], "label": r["label"], "phones": json.loads(r["phones"])}
        for r in conn.execute("SELECT * FROM households ORDER BY id ASC").fetchall()
    ]
    tankers = [_tanker_row_to_dict(r) for r in conn.execute("SELECT * FROM tankers ORDER BY id ASC").fetchall()]
    deliveries = [
        {
            "deliveryId": r["deliveryId"],
            "tankerId": r["tankerId"],
            "zoneId": r["zoneId"],
            "code": r["code"],
            "expiresAtMin": r["expiresAtMin"],
            "attemptsLeft": r["attemptsLeft"],
            "locked": bool(r["locked"]),
            "status": r["status"],
        }
        for r in conn.execute("SELECT * FROM deliveries ORDER BY rowid ASC").fetchall()
    ]
    road_states = [[r["edgeKey"], r["state"]] for r in conn.execute("SELECT edgeKey, state FROM road_states").fetchall()]

    flags = conn.execute("SELECT * FROM flags ORDER BY t DESC, rowid DESC").fetchall()
    ghost_alerts, misuse_flags, provisional = [], [], []
    for f in flags:
        if f["category"] == "ghost":
            ghost_alerts.append({
                "id": f["id"], "tankerId": f["tankerId"], "zoneId": f["zoneId"],
                "expectedOtp": f["expectedOtp"], "t": f["t"], "status": f["status"],
            })
        elif f["category"] == "misuse":
            misuse_flags.append({
                "id": f["id"], "kind": f["kind"], "zoneId": f["zoneId"], "hhId": f["hhId"],
                "phone": f["phone"], "reason": f["reason"], "t": f["t"], "status": f["status"],
            })
        elif f["category"] == "provisional":
            provisional.append({
                "id": f["id"], "phone": f["phone"], "zoneId": f["zoneId"],
                "key": f["keyPressed"], "t": f["t"], "status": f["status"],
            })

    audit_log = [
        {
            "idx": r["idx"], "t": r["t"], "actor": r["actor"],
            "text": r["text"], "prevHash": r["prevHash"], "hash": r["hash"],
        }
        for r in conn.execute("SELECT * FROM audit_log ORDER BY idx ASC").fetchall()
    ]

    return {
        "simMin": int(_get_meta(conn, "simMin", 0)),
        "heatwave": bool(_get_meta(conn, "heatwave", False)),
        "deliverySeq": int(_get_meta(conn, "deliverySeq", 100)),
        "zones": zones,
        "households": households,
        "deliveries": deliveries,
        "zoneActiveHouseholds": zone_active,
        "phoneCallHistory": list(_get_meta(conn, "phoneCallHistory", {}).items()),
        "tankers": tankers,
        "roadStates": road_states,
        "ghostAlerts": ghost_alerts,
        "misuseFlags": misuse_flags,
        "provisionalReports": provisional,
        "usedOtpCodes": _get_meta(conn, "usedOtpCodes", []),
        "auditLog": audit_log,
        "auditBackupSnapshot": _get_meta(conn, "auditBackupSnapshot", None),
        "stats": _get_meta(conn, "stats", {"duplicatesBlocked": 0, "misuseCaught": 0, "leaksFlagged": 0, "replaysBlocked": 0}),
        "lastDijkstraDebug": _get_meta(conn, "lastDijkstraDebug", None),
        "jal": _get_meta(conn, "jal", {"dirtyHomes": [], "closedValves": [], "linkedZoneId": "Z1"}),
    }


def _resp(conn: sqlite3.Connection, ok: bool, message: str, level: str = "info", screen_text: str | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "ok": ok,
        "message": message,
        "level": level,
        "screenText": screen_text or message,
        "extra": extra or {},
        "state": get_full_state(conn),
    }


# -------------------------------------------------------------------------
# Mutations (every action commits atomically to SQLite + hash-chained log)
# -------------------------------------------------------------------------
def toggle_heatwave(conn: sqlite3.Connection) -> dict[str, Any]:
    sim_min = int(_get_meta(conn, "simMin", 0))
    hw = not bool(_get_meta(conn, "heatwave", False))
    _set_meta(conn, "heatwave", hw)
    _append_audit(conn, sim_min, "Forecast", f"{'Enabled' if hw else 'Cleared'} heatwave demand multiplier (1.35×).")
    conn.commit()
    return _resp(conn, True, f"Heatwave {'ON (1.35×)' if hw else 'OFF'}.", "warn" if hw else "info")


def ivr_report(conn: sqlite3.Connection, phone: str, key: str, zone_id: str = "Z1", lang: str = "en") -> dict[str, Any]:
    sim_min = int(_get_meta(conn, "simMin", 0))
    heatwave = bool(_get_meta(conn, "heatwave", False))
    stats = _get_meta(conn, "stats", {"duplicatesBlocked": 0, "misuseCaught": 0, "leaksFlagged": 0, "replaysBlocked": 0})
    p2h, by_id = _household_lookup(conn)
    hi = lang == "hi"
    hh_id = p2h.get(phone)

    if not hh_id:
        if key in ("1", "2"):
            pid = f"PR-{_next_seq(conn)}"
            conn.execute(
                "INSERT INTO flags (id, category, zoneId, phone, keyPressed, t, status) VALUES (?, 'provisional', ?, ?, ?, ?, 'open')",
                (pid, zone_id, phone, key, sim_min),
            )
            _append_audit(conn, sim_min, "Provisional", f"Unregistered caller {phone} pressed {key} for {node_name(zone_id)}.")
            conn.commit()
            msg = (
                f"ℹ नया नंबर ({pid})\nआपकी सूचना अस्थायी रूप से दर्ज हुई। सत्यापन के बाद टैंकर भेजा जाएगा।"
                if hi else
                f"ℹ Unregistered Phone ({pid})\nSaved as PROVISIONAL for {node_name(zone_id)}. Pending landmark check."
            )
            return _resp(conn, True, f"Provisional request logged for {phone}.", "warn", msg)
        return _resp(conn, False, "Unregistered caller: press 1 or 2 for a provisional request.", "warn")

    hh = by_id[hh_id]
    zr = conn.execute("SELECT * FROM zones WHERE id = ?", (hh["zoneId"],)).fetchone()
    z = _zone_row_to_dict(zr)
    active_set = set(z["activeHouseholds"])

    if key == "9":
        last = z["lastReportByPhone"]
        if not last or last.get("phone") != phone or sim_min - last.get("t", -9999) > UNDO_WINDOW_MIN:
            txt = f"पिछले {UNDO_WINDOW_MIN} मिनट में कोई सूचना नहीं मिली।" if hi else f"No recent report from {phone} within {UNDO_WINDOW_MIN}m undo window."
            return _resp(conn, False, txt, "warn", txt)
        active_dels = conn.execute("SELECT COUNT(*) FROM deliveries WHERE zoneId = ? AND status = 'active'", (z["id"],)).fetchone()[0]
        if active_dels:
            txt = "टैंकर पहले ही निकल चुका है, रद्द नहीं हो सकता।" if hi else f"Cannot undo — tanker already dispatched to {node_name(z['id'])}."
            return _resp(conn, False, txt, "warn", txt)
        active_set.discard(hh_id)
        conn.execute(
            "UPDATE zones SET status=?, reservePct=?, reportTimeMin=?, lastReportByPhone=NULL, activeHouseholds=? WHERE id=?",
            (last["prevStatus"], last["prevReserve"], last["prevReportTimeMin"], json.dumps(sorted(active_set)), z["id"]),
        )
        _append_audit(conn, sim_min, "IVR Undo", f"{hh_id} retracted mistaken report at {node_name(z['id'])} (Key 9).")
        conn.commit()
        txt = f"✓ सूचना रद्द की गई ({node_name(z['id'])})।" if hi else f"✓ Report cancelled (Key 9). {node_name(z['id'])} reverted to {last['prevStatus'].upper()}."
        return _resp(conn, True, txt, "ok", txt)

    if key not in ("1", "2"):
        return _resp(conn, False, "Press 1 (Finished), 2 (Low), 3 (OTP Verify), or 9 (Undo).", "warn")

    call_hist = _get_meta(conn, "phoneCallHistory", {})
    recent = [t for t in call_hist.get(phone, []) if sim_min - t <= 5]
    recent.append(sim_min)
    call_hist[phone] = recent
    _set_meta(conn, "phoneCallHistory", call_hist)

    mins_since_drop = sim_min - z["lastDeliveryMin"]
    if key == "1" and z["status"] == "ok" and mins_since_drop < 45:
        expected_l = z["burnLph"] * get_demand_multiplier(z, sim_min, heatwave)["mult"] * (max(1, mins_since_drop) / 60.0)
        ratio = z["lastDeliveredL"] / max(1.0, expected_l)
        if mins_since_drop < 15:
            stats["misuseCaught"] += 1
            fid = f"MF-{_next_seq(conn)}"
            conn.execute("UPDATE zones SET pendingVerify=1 WHERE id=?", (z["id"],))
            conn.execute(
                "INSERT INTO flags (id, category, kind, zoneId, hhId, phone, reason, t, status) VALUES (?, 'misuse', 'misuse', ?, ?, ?, ?, ?, 'open')",
                (fid, z["id"], hh_id, phone, f"Pressed 1 only {mins_since_drop}m post-drop ({ratio:.1f}× normal burn — likely false report)", sim_min),
            )
            _append_audit(conn, sim_min, "Misuse Guard", f"Flagged {node_name(z['id'])} report ({mins_since_drop}m post-drop).")
            txt = f"⚠ असामान्य सूचना: {mins_since_drop} मिनट पहले ही पानी मिला था।" if hi else f"⚠ Suspicious Report: Verified drop was {mins_since_drop}m ago ({ratio:.1f}× burn). Held for review."
            toast = f"Misuse check triggered at {node_name(z['id'])}."
        else:
            stats["leaksFlagged"] += 1
            fid = f"LK-{_next_seq(conn)}"
            conn.execute("UPDATE zones SET pendingVerify=1, leakSuspect=1 WHERE id=?", (z["id"],))
            conn.execute(
                "INSERT INTO flags (id, category, kind, zoneId, hhId, phone, reason, t, status) VALUES (?, 'misuse', 'leak', ?, ?, ?, ?, ?, 'open')",
                (fid, z["id"], hh_id, phone, f"Empty {mins_since_drop}m after {z['lastDeliveredL']} L drop ({ratio:.1f}× burn) — possible pipe leak / tapping", sim_min),
            )
            _append_audit(conn, sim_min, "Leak Detector", f"Burn anomaly at {node_name(z['id'])} ({ratio:.1f}×) — linked to JalRakshak.")
            txt = f"⚠ संभावित पाइप रिसाव ({ratio:.1f}× खपत)। Leak Trace खोलें।" if hi else f"⚠ Possible Pipe Leak ({ratio:.1f}× normal drain). Open Leak Trace linked to {node_name(z['id'])}."
            toast = f"Leak anomaly flagged at {node_name(z['id'])}!"
        _set_meta(conn, "stats", stats)
        conn.commit()
        return _resp(conn, True, toast, "warn", txt)

    if len(recent) >= 4:
        stats["misuseCaught"] += 1
        fid = f"RL-{_next_seq(conn)}"
        conn.execute(
            "INSERT INTO flags (id, category, kind, zoneId, hhId, phone, reason, t, status) VALUES (?, 'misuse', 'misuse', ?, ?, ?, ?, ?, 'open')",
            (fid, z["id"], hh_id, phone, f"Rapid repeat calls ({len(recent)} in 5 min)", sim_min),
        )
        _set_meta(conn, "stats", stats)
        _append_audit(conn, sim_min, "Misuse Guard", f"Rate-limited {phone} ({hh_id}).")
        conn.commit()
        txt = f"⚠ Rate limited ({len(recent)} calls in 5m). Existing state kept."
        return _resp(conn, False, txt, "warn", txt)

    req_status = "critical" if key == "1" else "low"
    if hh_id in active_set and (z["status"] == req_status or (z["status"] == "critical" and req_status == "low")):
        stats["duplicatesBlocked"] += 1
        _set_meta(conn, "stats", stats)
        _append_audit(conn, sim_min, "Dedup (HashMap)", f"Blocked duplicate {req_status} from {phone} — {hh_id} already counted.")
        conn.commit()
        txt = f"ℹ एक घर, एक अनुरोध ({hh_id})\nदोहराई गई सूचना अमान्य।" if hi else f"ℹ One Home, One Request\n{hh_id} already counted via linked phone. Duplicate blocked."
        return _resp(conn, False, f"Duplicate blocked for {hh_id}.", "warn", txt)

    undo_snap = {
        "phone": phone, "t": sim_min, "prevStatus": z["status"],
        "prevReserve": z["reservePct"], "prevReportTimeMin": z["reportTimeMin"],
    }
    active_set.add(hh_id)
    new_reserve = min(z["reservePct"], 10 if key == "1" else 32)
    new_rep = z["reportTimeMin"] if z["reportTimeMin"] is not None else sim_min
    conn.execute(
        "UPDATE zones SET status=?, reservePct=?, reportTimeMin=?, lastReportByPhone=?, activeHouseholds=? WHERE id=?",
        (req_status, new_reserve, new_rep, json.dumps(undo_snap), json.dumps(sorted(active_set)), z["id"]),
    )
    _append_audit(conn, sim_min, "IVR", f"{node_name(z['id'])} ({hh_id}) pressed {key} ({'Finished' if req_status == 'critical' else 'Low'}).")
    conn.commit()
    rank = next((i + 1 for i, it in enumerate(_priority_sorted(conn)) if it["zoneId"] == z["id"]), 1)
    txt = (
        f"✓ दर्ज: {'पानी खत्म' if key == '1' else 'कम पानी'} ({node_name(z['id'])})\nप्राथमिकता #{rank}। रद्द करने हेतु 9 दबाएं।"
        if hi else
        f"✓ Recorded: {'FINISHED' if key == '1' else 'LOW'} ({node_name(z['id'])})\nQueue rank #{rank}. Press 9 within 10m to undo."
    )
    return _resp(conn, True, f"{node_name(z['id'])} → {req_status.upper()} (#{rank})", "crit" if key == "1" else "warn", txt)


def verify_delivery(
    conn: sqlite3.Connection,
    delivery_id: str | None = None,
    code: str = "",
    phone: str = "",
    zone_id: str = "Z1",
    backup_override: bool = False,
) -> dict[str, Any]:
    sim_min = int(_get_meta(conn, "simMin", 0))
    stats = _get_meta(conn, "stats", {"duplicatesBlocked": 0, "misuseCaught": 0, "leaksFlagged": 0, "replaysBlocked": 0})
    used_codes = set(_get_meta(conn, "usedOtpCodes", []))
    p2h, by_id = _household_lookup(conn)
    hh_id = p2h.get(phone)
    target_zone = by_id[hh_id]["zoneId"] if hh_id else zone_id
    entered = (code or "").strip()

    active_rows = conn.execute("SELECT * FROM deliveries WHERE status='active' ORDER BY rowid ASC").fetchall()
    active_all = [dict(r) for r in active_rows]

    if not backup_override and entered in used_codes and not any(d["code"] == entered for d in active_all):
        stats["replaysBlocked"] += 1
        _set_meta(conn, "stats", stats)
        _append_audit(conn, sim_min, "OTP Security", f"Blocked replay of already-used OTP #{entered}.")
        conn.commit()
        txt = f"✗ Replay Blocked! OTP #{entered} was already used on an earlier drop."
        return _resp(conn, False, "Replay attack blocked.", "crit", txt)

    target_del = None
    if delivery_id:
        target_del = next((d for d in active_all if d["deliveryId"] == delivery_id), None)
    elif backup_override:
        target_del = next((d for d in active_all if d["zoneId"] == target_zone), None) or next((d for d in active_all if d["zoneId"] == zone_id), None)
    else:
        target_del = next((d for d in active_all if d["zoneId"] == target_zone and d["code"] == entered), None) or next((d for d in active_all if d["code"] == entered), None)

    if not backup_override and not target_del:
        z_del = next((d for d in active_all if d["zoneId"] == target_zone and not d["locked"]), None)
        if z_del:
            left = z_del["attemptsLeft"] - 1
            if left <= 0:
                conn.execute("UPDATE deliveries SET attemptsLeft=0, locked=1 WHERE deliveryId=?", (z_del["deliveryId"],))
                fid = f"LK-{_next_seq(conn)}"
                conn.execute(
                    "INSERT INTO flags (id, category, kind, zoneId, hhId, phone, reason, t, status) VALUES (?, 'misuse', 'security', ?, ?, ?, ?, ?, 'open')",
                    (fid, z_del["zoneId"], hh_id or "Unknown", phone, f"OTP locked after 3 failed attempts ({z_del['deliveryId']})", sim_min),
                )
                _append_audit(conn, sim_min, "OTP Lockout", f"Locked OTP for {node_name(z_del['zoneId'])} ({z_del['deliveryId']}).")
                conn.commit()
                txt = "✗ OTP LOCKED (3 failed attempts). Flagged to Alerts; use Backup Verify if verified."
                return _resp(conn, False, f"OTP locked for {node_name(z_del['zoneId'])}!", "crit", txt)
            conn.execute("UPDATE deliveries SET attemptsLeft=? WHERE deliveryId=?", (left, z_del["deliveryId"]))
            conn.commit()
            txt = f"✗ Wrong OTP for {node_name(z_del['zoneId'])}. {left} attempt(s) left."
            return _resp(conn, False, txt, "warn", txt)
        txt = f'No unlocked active delivery matching OTP "{entered}".'
        return _resp(conn, False, txt, "warn", txt)

    if not target_del:
        return _resp(conn, False, "No active delivery to verify.", "warn")
    if not backup_override and target_del["locked"]:
        return _resp(conn, False, "✗ OTP locked. Use Backup Verify only after operator check.", "crit")
    if not backup_override and sim_min > target_del["expiresAtMin"]:
        conn.execute("UPDATE deliveries SET status='expired' WHERE deliveryId=?", (target_del["deliveryId"],))
        fid = f"EX-{_next_seq(conn)}"
        conn.execute(
            "INSERT INTO flags (id, category, kind, zoneId, hhId, phone, reason, t, status) VALUES (?, 'misuse', 'security', ?, ?, ?, ?, ?, 'open')",
            (fid, target_del["zoneId"], hh_id or "N/A", phone, f"Expired OTP used ({sim_min - target_del['expiresAtMin']}m past {OTP_TTL_MIN}m TTL)", sim_min),
        )
        _append_audit(conn, sim_min, "OTP Expired", f"Rejected expired OTP #{target_del['code']} ({target_del['deliveryId']}).")
        conn.commit()
        txt = f"✗ OTP Expired (TTL {OTP_TTL_MIN}m exceeded). Use Backup Verify."
        return _resp(conn, False, f"OTP expired for {node_name(target_del['zoneId'])}.", "warn", txt)

    zr = conn.execute("SELECT * FROM zones WHERE id=?", (target_del["zoneId"],)).fetchone()
    z = _zone_row_to_dict(zr)
    tr = conn.execute("SELECT * FROM tankers WHERE id=?", (target_del["tankerId"],)).fetchone()
    t = _tanker_row_to_dict(tr) if tr else None

    cur_l = z["capacityL"] * (z["reservePct"] / 100.0)
    needed_l = max(0.0, z["capacityL"] - cur_l)
    delivered_l = min(t["loadL"], needed_l) if t else needed_l
    new_pct = min(100.0, round(((cur_l + delivered_l) / z["capacityL"]) * 100.0, 1))
    is_partial = new_pct < 95.0
    new_status = "ok" if new_pct >= 60 else ("low" if new_pct >= 28 else "critical")
    new_active = z["activeHouseholds"] if is_partial else []
    new_rep = z["reportTimeMin"] if is_partial else None

    conn.execute(
        """UPDATE zones SET reservePct=?, lastDeliveredL=?, lastDeliveryMin=?, status=?,
           reportTimeMin=?, activeHouseholds=?, pendingVerify=0, leakSuspect=0 WHERE id=?""",
        (new_pct, round(delivered_l), sim_min, new_status, new_rep, json.dumps(new_active), z["id"]),
    )
    conn.execute("UPDATE deliveries SET status='verified' WHERE deliveryId=?", (target_del["deliveryId"],))
    used_codes.add(target_del["code"])
    _set_meta(conn, "usedOtpCodes", sorted(used_codes))

    if t:
        rem_load = max(0, round(t["loadL"] - delivered_l))
        t_status = "needs_refill" if rem_load < 2000 else "idle"
        conn.execute(
            "UPDATE tankers SET nodeId=?, loadL=?, targetZoneId=NULL, route='[]', routeStep=0, etaMin=0, distanceKm=0, status=?, refilling=0 WHERE id=?",
            (z["id"], rem_load, t_status, t["id"]),
        )
        conn.execute(
            "UPDATE flags SET status='resolved' WHERE category='ghost' AND tankerId=? AND zoneId=? AND status='open'",
            (t["id"], z["id"]),
        )

    tag = "Backup Verifier" if backup_override else f"OTP #{target_del['code']}"
    _append_audit(
        conn, sim_min,
        "Backup Verify" if backup_override else "OTP Verified",
        f"{t['id'] if t else target_del['tankerId']} dropped {round(delivered_l)} L at {node_name(z['id'])} ({new_pct}%{', PARTIAL' if is_partial else ''}) via {tag}.",
    )
    conn.commit()
    txt = f"✓ {'PARTIAL' if is_partial else 'FULL'} Drop ({round(delivered_l)} L) verified!\n{node_name(z['id'])} now {new_pct}% ({new_status.upper()})."
    return _resp(conn, True, f"{node_name(z['id'])} filled to {new_pct}% ({round(delivered_l)} L).", "warn" if is_partial else "ok", txt)


def dispatch_tanker(conn: sqlite3.Connection, zone_id: str) -> dict[str, Any]:
    zr = conn.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
    if not zr:
        return _resp(conn, False, f"Unknown zone {zone_id}.", "crit")
    sim_min = int(_get_meta(conn, "simMin", 0))
    road_states = _road_states_dict(conn)
    idle_rows = conn.execute("SELECT * FROM tankers WHERE status='idle' AND loadL >= 2000 ORDER BY id ASC").fetchall()
    if not idle_rows:
        return _resp(conn, False, "No loaded idle tankers available — refill empty tankers at a depot.", "warn")

    best_t, best_r = None, None
    for tr in idle_rows:
        t = _tanker_row_to_dict(tr)
        res = dijkstra(t["nodeId"], zone_id, road_states, t["capacityL"], False)
        if res["reachable"] and (best_r is None or res["etaMin"] < best_r["etaMin"]):
            best_t, best_r = t, res

    if not best_t or not best_r:
        return _resp(conn, False, f"No passable route for available tankers to {node_name(zone_id)}.", "crit")

    code = str(random.randint(1000, 9999))
    did = f"DL-{_next_seq(conn)}"
    conn.execute(
        "UPDATE tankers SET status='enroute', targetZoneId=?, route=?, routeStep=0, distanceKm=?, etaMin=?, refilling=0 WHERE id=?",
        (zone_id, json.dumps(best_r["path"]), best_r["distanceKm"], best_r["etaMin"], best_t["id"]),
    )
    conn.execute(
        "INSERT INTO deliveries (deliveryId, tankerId, zoneId, code, expiresAtMin, attemptsLeft, locked, status) VALUES (?, ?, ?, ?, ?, 3, 0, 'active')",
        (did, best_t["id"], zone_id, code, sim_min + OTP_TTL_MIN),
    )
    _set_meta(conn, "lastDijkstraDebug", {
        "tanker": f"{best_t['id']} ({round(best_t['loadL'] / 1000)}k L)",
        "from": node_name(best_t["nodeId"]), "to": node_name(zone_id),
        "path": [node_name(p) for p in best_r["path"]],
        "distanceKm": best_r["distanceKm"], "etaMin": best_r["etaMin"],
    })
    active_cnt = conn.execute("SELECT COUNT(*) FROM deliveries WHERE zoneId=? AND status='active'", (zone_id,)).fetchone()[0]
    _append_audit(
        conn, sim_min, "Dispatch",
        f"{best_t['id']} ({best_t['loadL']} L) → {node_name(zone_id)} ({best_r['distanceKm']} km, {best_r['etaMin']}m ETA, {did}, OTP #{code}){' [SPLIT]' if active_cnt > 1 else ''}.",
    )
    conn.commit()
    return _resp(conn, True, f"{best_t['id']} dispatched → {node_name(zone_id)} (OTP {code}{' · split drop' if active_cnt > 1 else ''})", "info", extra={"deliveryId": did, "tankerId": best_t["id"], "otp": code})


def dispatch_top_urgent(conn: sqlite3.Connection) -> dict[str, Any]:
    for item in _priority_sorted(conn):
        zr = conn.execute("SELECT * FROM zones WHERE id=?", (item["zoneId"],)).fetchone()
        z = _zone_row_to_dict(zr)
        committed = conn.execute(
            """SELECT COALESCE(SUM(t.loadL), 0) FROM deliveries d
               JOIN tankers t ON t.id = d.tankerId
               WHERE d.zoneId = ? AND d.status = 'active'""",
            (z["id"],),
        ).fetchone()[0]
        need = (z["capacityL"] * (1.0 - z["reservePct"] / 100.0)) - committed
        if need > 1500:
            return dispatch_tanker(conn, z["id"])
    return _resp(conn, True, "All urgent areas already have enough water committed.", "ok")


def refill_tanker(conn: sqlite3.Connection, tanker_id: str) -> dict[str, Any]:
    tr = conn.execute("SELECT * FROM tankers WHERE id=?", (tanker_id,)).fetchone()
    if not tr:
        return _resp(conn, False, f"Unknown tanker {tanker_id}.", "crit")
    t = _tanker_row_to_dict(tr)
    sim_min = int(_get_meta(conn, "simMin", 0))
    rs = _road_states_dict(conn)
    r1 = dijkstra(t["nodeId"], "D1", rs, t["capacityL"], False)
    r2 = dijkstra(t["nodeId"], "D2", rs, t["capacityL"], False)
    if not r1["reachable"] and not r2["reachable"]:
        return _resp(conn, False, "Depots unreachable — clear a road block.", "crit")
    if r1["reachable"] and (not r2["reachable"] or r1["etaMin"] <= r2["etaMin"]):
        depot, best = "D1", r1
    else:
        depot, best = "D2", r2
    conn.execute(
        "UPDATE tankers SET status='enroute', refilling=1, targetZoneId=?, route=?, routeStep=0, distanceKm=?, etaMin=? WHERE id=?",
        (depot, json.dumps(best["path"]), best["distanceKm"], best["etaMin"], tanker_id),
    )
    _append_audit(conn, sim_min, "Refill", f"{tanker_id} routing to {node_name(depot)} ({best['distanceKm']} km).")
    conn.commit()
    return _resp(conn, True, f"{tanker_id} routing to {node_name(depot)} to refill.", "info")


def _step_tankers_internal(conn: sqlite3.Connection, sim_min: int) -> tuple[int, str]:
    moved = 0
    note = ""
    for tr in conn.execute("SELECT * FROM tankers WHERE status='enroute'").fetchall():
        t = _tanker_row_to_dict(tr)
        route = t["route"]
        if len(route) < 2:
            continue
        moved += 1
        step = t["routeStep"]
        eta = t["etaMin"]
        nid = t["nodeId"]
        if step < len(route) - 1:
            step += 1
            nid = route[step]
            eta = max(0, eta - round(eta / max(1, len(route) - step)))
        if step >= len(route) - 1:
            if t["refilling"]:
                conn.execute(
                    "UPDATE tankers SET nodeId=?, loadL=capacityL, status='idle', refilling=0, targetZoneId=NULL, route='[]', routeStep=0, etaMin=0 WHERE id=?",
                    (nid, t["id"]),
                )
                _append_audit(conn, sim_min, "Refill Complete", f"{t['id']} refilled to {t['capacityL']} L at {node_name(nid)}.")
                note = f"{t['id']} refilled ({t['capacityL']} L)!"
            else:
                conn.execute(
                    "UPDATE tankers SET nodeId=?, status='arrived', routeStep=?, etaMin=0 WHERE id=?",
                    (nid, step, t["id"]),
                )
                note = f"{t['id']} arrived at {node_name(t['targetZoneId'])} — verify OTP!"
        else:
            conn.execute(
                "UPDATE tankers SET nodeId=?, routeStep=?, etaMin=? WHERE id=?",
                (nid, step, eta, t["id"]),
            )
    return moved, note


def step_tankers(conn: sqlite3.Connection, quiet: bool = False) -> dict[str, Any]:
    sim_min = int(_get_meta(conn, "simMin", 0))
    moved, note = _step_tankers_internal(conn, sim_min)
    conn.commit()
    if moved == 0 and not quiet:
        return _resp(conn, True, "No tankers currently en route.", "info")
    return _resp(conn, True, note or f"Moved {moved} tanker(s) one hop.", "ok" if "refilled" in note else "info")


def simulate_clock(conn: sqlite3.Connection, mins: int = 30) -> dict[str, Any]:
    mins = max(1, min(180, int(mins)))
    sim_min = int(_get_meta(conn, "simMin", 0)) + mins
    heatwave = bool(_get_meta(conn, "heatwave", False))
    _set_meta(conn, "simMin", sim_min)

    for zr in conn.execute("SELECT * FROM zones").fetchall():
        z = _zone_row_to_dict(zr)
        mult = get_demand_multiplier(z, sim_min, heatwave)["mult"]
        drop_pct = (z["burnLph"] * mult * (mins / 60.0)) / z["capacityL"] * 100.0
        new_pct = max(0.0, round(z["reservePct"] - drop_pct, 1))
        status, rep = z["status"], z["reportTimeMin"]
        if new_pct <= 14 and status != "critical":
            status = "critical"
            rep = sim_min if rep is None else rep
        elif new_pct <= 35 and status == "ok":
            status = "low"
            rep = sim_min if rep is None else rep
        conn.execute("UPDATE zones SET reservePct=?, status=?, reportTimeMin=? WHERE id=?", (new_pct, status, rep, z["id"]))

    _, note = _step_tankers_internal(conn, sim_min)
    conn.commit()
    return _resp(conn, True, note or f"Simulated +{mins} min consumption.", "info")


def ghost_claim(conn: sqlite3.Connection, tanker_id: str) -> dict[str, Any]:
    tr = conn.execute("SELECT * FROM tankers WHERE id=?", (tanker_id,)).fetchone()
    if not tr:
        return _resp(conn, False, "Tanker not found.", "crit")
    t = _tanker_row_to_dict(tr)
    if not t["targetZoneId"] or t["refilling"]:
        return _resp(conn, False, "Tanker is not on a zone delivery.", "warn")
    sim_min = int(_get_meta(conn, "simMin", 0))
    dr = conn.execute("SELECT code FROM deliveries WHERE tankerId=? AND status='active' LIMIT 1", (tanker_id,)).fetchone()
    exp_otp = dr["code"] if dr else "N/A"
    gid = f"GA-{_next_seq(conn)}"
    conn.execute("UPDATE tankers SET status='ghost', nodeId=? WHERE id=?", (t["targetZoneId"], tanker_id))
    conn.execute(
        "INSERT INTO flags (id, category, zoneId, tankerId, expectedOtp, t, status) VALUES (?, 'ghost', ?, ?, ?, ?, 'open')",
        (gid, t["targetZoneId"], tanker_id, exp_otp, sim_min),
    )
    _append_audit(conn, sim_min, "Ghost Alert", f"{tanker_id} claimed delivery at {node_name(t['targetZoneId'])} WITHOUT OTP.")
    conn.commit()
    return _resp(conn, True, f"🚨 Ghost Tanker Alert: {tanker_id} unconfirmed!", "crit")


def resolve_ghost(conn: sqlite3.Connection, alert_id: str) -> dict[str, Any]:
    fr = conn.execute("SELECT * FROM flags WHERE id=? AND category='ghost'", (alert_id,)).fetchone()
    if not fr:
        return _resp(conn, False, "Ghost alert not found.", "warn")
    sim_min = int(_get_meta(conn, "simMin", 0))
    conn.execute("UPDATE flags SET status='resolved' WHERE id=?", (alert_id,))
    conn.execute(
        "UPDATE deliveries SET status='ghost' WHERE tankerId=? AND zoneId=? AND status='active'",
        (fr["tankerId"], fr["zoneId"]),
    )
    tr = conn.execute("SELECT loadL FROM tankers WHERE id=?", (fr["tankerId"],)).fetchone()
    if tr:
        new_st = "needs_refill" if tr["loadL"] < 2000 else "idle"
        conn.execute("UPDATE tankers SET status=?, targetZoneId=NULL, route='[]' WHERE id=?", (new_st, fr["tankerId"]))
    _append_audit(conn, sim_min, "Operator", f"Resolved ghost alert {alert_id} ({node_name(fr['zoneId'])}).")
    conn.commit()
    return _resp(conn, True, f"Ghost alert {alert_id} resolved.", "ok")


def handle_flag(conn: sqlite3.Connection, flag_id: str, decision: str) -> dict[str, Any]:
    fr = conn.execute("SELECT * FROM flags WHERE id=? AND category='misuse'", (flag_id,)).fetchone()
    if not fr:
        return _resp(conn, False, "Flag not found.", "warn")
    sim_min = int(_get_meta(conn, "simMin", 0))
    status_val = "approved" if decision == "approved" else "dismissed"
    conn.execute("UPDATE flags SET status=? WHERE id=?", (status_val, flag_id))
    if status_val == "approved":
        conn.execute(
            "UPDATE zones SET status='critical', reservePct=MIN(reservePct, 10), reportTimeMin=?, pendingVerify=0 WHERE id=?",
            (sim_min, fr["zoneId"]),
        )
        _append_audit(conn, sim_min, "Operator", f"Approved flag {flag_id} — {node_name(fr['zoneId'])} escalated to Critical.")
    else:
        conn.execute("UPDATE zones SET pendingVerify=0, leakSuspect=0 WHERE id=?", (fr["zoneId"],))
        _append_audit(conn, sim_min, "Operator", f"Dismissed flag {flag_id} at {node_name(fr['zoneId'])}.")
    conn.commit()
    return _resp(conn, True, f"Flag {flag_id} {status_val}.", "ok")


def handle_provisional(conn: sqlite3.Connection, prov_id: str, approve: bool) -> dict[str, Any]:
    fr = conn.execute("SELECT * FROM flags WHERE id=? AND category='provisional'", (prov_id,)).fetchone()
    if not fr:
        return _resp(conn, False, "Provisional report not found.", "warn")
    sim_min = int(_get_meta(conn, "simMin", 0))
    conn.execute("UPDATE flags SET status=? WHERE id=?", ("approved" if approve else "dismissed", prov_id))
    if approve:
        zr = conn.execute("SELECT reservePct, reportTimeMin FROM zones WHERE id=?", (fr["zoneId"],)).fetchone()
        new_st = "critical" if fr["keyPressed"] == "1" else "low"
        new_pct = min(zr["reservePct"], 10 if fr["keyPressed"] == "1" else 32)
        rep = zr["reportTimeMin"] if zr["reportTimeMin"] is not None else sim_min
        conn.execute("UPDATE zones SET status=?, reservePct=?, reportTimeMin=? WHERE id=?", (new_st, new_pct, rep, fr["zoneId"]))
        _append_audit(conn, sim_min, "Operator", f"Verified provisional {prov_id} ({fr['phone']}) → {node_name(fr['zoneId'])}.")
    else:
        _append_audit(conn, sim_min, "Operator", f"Rejected provisional {prov_id}.")
    conn.commit()
    return _resp(conn, True, f"Provisional {prov_id} {'verified' if approve else 'rejected'}.", "ok")


def cycle_road(conn: sqlite3.Connection, a: str, b: str) -> dict[str, Any]:
    k = edge_key(a, b)
    sim_min = int(_get_meta(conn, "simMin", 0))
    row = conn.execute("SELECT state FROM road_states WHERE edgeKey=?", (k,)).fetchone()
    cur = row["state"] if row else "open"
    nxt = "slow" if cur == "open" else ("blocked" if cur == "slow" else "open")
    if nxt == "open":
        conn.execute("DELETE FROM road_states WHERE edgeKey=?", (k,))
    else:
        conn.execute(
            "INSERT INTO road_states (edgeKey, state) VALUES (?, ?) ON CONFLICT(edgeKey) DO UPDATE SET state=excluded.state",
            (k, nxt),
        )
    _append_audit(conn, sim_min, "Road Update", f"{node_name(a)}–{node_name(b)} set to {nxt.upper()}.")
    rs = _road_states_dict(conn)
    warning = ""
    for tr in conn.execute("SELECT * FROM tankers WHERE status='enroute' AND targetZoneId IS NOT NULL").fetchall():
        t = _tanker_row_to_dict(tr)
        res = dijkstra(t["nodeId"], t["targetZoneId"], rs, t["capacityL"], False)
        if res["reachable"]:
            conn.execute(
                "UPDATE tankers SET route=?, routeStep=0, distanceKm=?, etaMin=? WHERE id=?",
                (json.dumps(res["path"]), res["distanceKm"], res["etaMin"], t["id"]),
            )
        else:
            warning = f"⚠ {t['id']} route cut off! Clear a block."
    conn.commit()
    return _resp(conn, True, warning or f"{node_name(a)}–{node_name(b)} → {nxt.upper()}.", "crit" if warning else "info")


def override_zone(conn: sqlite3.Connection, zone_id: str, new_status: str) -> dict[str, Any]:
    if new_status not in ("ok", "low", "critical"):
        return _resp(conn, False, "Invalid status.", "crit")
    zr = conn.execute("SELECT * FROM zones WHERE id=?", (zone_id,)).fetchone()
    if not zr:
        return _resp(conn, False, "Zone not found.", "crit")
    z = _zone_row_to_dict(zr)
    sim_min = int(_get_meta(conn, "simMin", 0))
    if new_status == "ok":
        conn.execute("UPDATE zones SET status='ok', reservePct=85, reportTimeMin=NULL, lastDeliveryMin=?, activeHouseholds='[]' WHERE id=?", (sim_min, zone_id))
    elif new_status == "low":
        conn.execute("UPDATE zones SET status='low', reservePct=MIN(reservePct, 32), reportTimeMin=COALESCE(reportTimeMin, ?) WHERE id=?", (sim_min, zone_id))
    else:
        conn.execute("UPDATE zones SET status='critical', reservePct=MIN(reservePct, 10), reportTimeMin=COALESCE(reportTimeMin, ?) WHERE id=?", (sim_min, zone_id))
    _append_audit(conn, sim_min, "Manual Override", f"{node_name(zone_id)} {z['status'].upper()} → {new_status.upper()}.")
    conn.commit()
    return _resp(conn, True, f"Manual override logged: {node_name(zone_id)} → {new_status.upper()}.", "info")


def verify_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY idx ASC").fetchall()]
    return verify_chain_rows(rows)


def tamper_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY idx ASC").fetchall()]
    if len(rows) < 2:
        return _resp(conn, False, "Need at least 2 audit entries to tamper.", "warn")
    if not _get_meta(conn, "auditBackupSnapshot", None):
        _set_meta(conn, "auditBackupSnapshot", rows)
    conn.execute(
        "UPDATE audit_log SET text = '[TAMPERED] Operator silently erased critical shortage record.' WHERE idx = ?",
        (rows[1]["idx"],),
    )
    conn.commit()
    res = verify_audit(conn)
    return _resp(conn, True, f"✗ Tamper detected at entry #{res['brokenIdx']}: {res['reason']}!", "crit", extra={"auditVerify": res})


def restore_audit(conn: sqlite3.Connection) -> dict[str, Any]:
    snap = _get_meta(conn, "auditBackupSnapshot", None)
    if snap:
        conn.execute("DELETE FROM audit_log")
        for e in snap:
            conn.execute(
                "INSERT INTO audit_log (idx, t, actor, text, prevHash, hash) VALUES (?, ?, ?, ?, ?, ?)",
                (e["idx"], e["t"], e["actor"], e["text"], e["prevHash"], e["hash"]),
            )
        _set_meta(conn, "auditBackupSnapshot", None)
        conn.commit()
    res = verify_audit(conn)
    return _resp(conn, True, f"✓ SHA-256 chain intact across {res['count']} entries.", "ok", extra={"auditVerify": res})


def update_jal(conn: sqlite3.Connection, action: str, node_id: str | None = None, zone_id: str | None = None) -> dict[str, Any]:
    jal = _get_meta(conn, "jal", {"dirtyHomes": [], "closedValves": [], "linkedZoneId": "Z1"})
    dirty = set(jal.get("dirtyHomes", []))
    closed = set(jal.get("closedValves", []))
    linked = jal.get("linkedZoneId", "Z1")

    if action == "toggle_home" and node_id:
        dirty.symmetric_difference_update({node_id})
    elif action == "toggle_valve" and node_id:
        closed.symmetric_difference_update({node_id})
    elif action == "demo":
        dirty = {"H1", "H2", "H3"}
        closed = set()
    elif action == "reset":
        dirty, closed = set(), set()
    elif action == "link_zone" and zone_id:
        linked = zone_id
    elif action == "open_for_zone" and zone_id:
        linked = zone_id
        dirty = {"H1", "H2", "H3"}
        closed = set()

    _set_meta(conn, "jal", {"dirtyHomes": sorted(dirty), "closedValves": sorted(closed), "linkedZoneId": linked})
    conn.commit()
    return _resp(conn, True, f"Pipe trace updated (linked: {node_name(linked)}).", "info")


# -------------------------------------------------------------------------
# Deterministic Benchmark (Naive FCFS vs TankerSaathi)
# -------------------------------------------------------------------------
def run_benchmark(key: str) -> dict[str, Any]:
    if key not in BENCH_SCENARIOS:
        key = "heatwave"
    sc = BENCH_SCENARIOS[key]
    road_states = {edge_key(a, b): st for a, b, st in sc["roadMap"]}
    z_info = {z["id"]: z for z in _seed_zones()}

    def sim(smart: bool) -> dict[str, Any]:
        fleet = [
            {"id": "T-01", "nodeId": "D1", "cap": 10000, "freeAt": 0},
            {"id": "T-02", "nodeId": "D2", "cap": 12000, "freeAt": 0},
            {"id": "T-03", "nodeId": "J1", "cap": 8000, "freeAt": 0},
        ]
        queue = []
        wasted, ghost_caught, ghost_missed, total_eta, total_km, dry_outs = 0, 0, 0, 0, 0, 0
        prio_waits = []

        for ev in sc["events"]:
            is_spam = bool(ev.get("dup") or ev.get("fraud"))
            if smart and is_spam:
                continue
            if not smart and is_spam:
                wasted += 1
            queue.append({**ev, "isPrio": bool(z_info[ev["z"]]["hospital"] or z_info[ev["z"]]["school"])})

        if smart:
            def rank_key(ev: dict[str, Any]) -> float:
                z = z_info[ev["z"]]
                return -((50 if ev["type"] == "critical" else 28) + (24 if z["hospital"] else 0) + (12 if z["school"] else 0) + min(18, round(z["households"] / 14)) - ev["t"] * 0.45)
            queue.sort(key=rank_key)

        for ev in queue:
            chosen, best_route, best_score = fleet[0], None, float("inf")
            for t in fleet:
                r = dijkstra(t["nodeId"], ev["z"], road_states, t["cap"], not smart)
                if not r["reachable"]:
                    continue
                real_r = r if smart else dijkstra(t["nodeId"], ev["z"], road_states, t["cap"], False)
                score = (t["freeAt"] + r["etaMin"]) if smart else t["freeAt"]
                if score < best_score:
                    best_score = score
                    chosen = t
                    best_route = real_r if real_r["reachable"] else r
            if not best_route:
                dry_outs += 1
                continue
            depart = max(ev["t"], chosen["freeAt"])
            wait = (depart - ev["t"]) + best_route["etaMin"]
            if ev["isPrio"]:
                prio_waits.append(wait)
            if ev["type"] == "critical" and wait > 38:
                dry_outs += 1
            if ev.get("ghost"):
                if smart:
                    ghost_caught += 1
                else:
                    ghost_missed += 1
            total_eta += best_route["etaMin"]
            total_km += best_route["distanceKm"]
            chosen["freeAt"] = depart + best_route["etaMin"] + 12
            chosen["nodeId"] = ev["z"]

        avg_wait = round(sum(prio_waits) / len(prio_waits)) if prio_waits else 0
        return {
            "avgHospWait": avg_wait,
            "totalEta": total_eta,
            "totalKm": total_km,
            "wastedDispatches": wasted,
            "ghostCaught": ghost_caught,
            "ghostUncaught": ghost_missed,
            "dryOuts": dry_outs,
        }

    return {"scenario": sc, "naive": sim(False), "smart": sim(True)}
