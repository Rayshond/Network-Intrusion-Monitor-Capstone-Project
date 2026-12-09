"""
gateway.py — the "security gateway" for the IoT capstone project.

Step 1 (done): receive and log traffic from IoT devices (/ingest, /stats).
Step 5 (this version): a live dashboard at /dashboard (needs dashboard.html next to this file).
Step 4: simulated quarantine. The detector can tell the gateway to
quarantine a device; the gateway then rejects that device's messages (HTTP 403)
until it is released. No real network is touched, it is purely a software block.
Step 2: feature extraction. A background thread turns the raw
traffic log into per-device features every few seconds and stores them in a
`features` table. This is the dataset the Step 3 anomaly detector trains on.

Run:
    pip3 install flask --user
    python3 gateway.py

Endpoints:
    POST /ingest                 devices send their messages here
    GET  /stats                  quick per-device counts, last 60s (from Step 1)
    GET  /features               latest feature row for each device
    GET  /features/history       recent feature rows (?device_id=esp32-01&limit=50)
    GET  /features/export.csv    every feature row as CSV (training data for Step 3)
    POST /quarantine             block a device   {"device_id": "esp32-02", "reason": "..."}
    GET  /quarantine             who is blocked right now, and how many messages were rejected
    GET  /release/<device_id>    let a device back in (open in your browser)
    GET  /events                 log of quarantine/release actions
    GET  /dashboard              live dashboard page (open this in your browser)
    POST /scores, GET /scores    the detector reports its latest score per device here
"""

import csv
import io
import sqlite3
import threading
import time
from datetime import datetime

from flask import Flask, Response, jsonify, request, send_file

app = Flask(__name__)

DB_PATH = "traffic.db"
WINDOW_SECONDS = 60       # how far back each feature row looks
FEATURE_INTERVAL = 5      # how often a new feature row is computed (seconds)
DEVICE_LOOKBACK = 300     # devices seen within this many seconds still get feature rows


# Devices currently blocked. Kept in memory on purpose: restarting the gateway
# gives a clean slate for demos. The events table keeps the history.
quarantined = {}      # device_id -> {"since": timestamp, "reason": str, "blocked": count}
quarantine_lock = threading.Lock()


def log_event(device_id, event, detail=""):
    conn = get_conn()
    conn.execute("INSERT INTO events (ts, device_id, event, detail) VALUES (?, ?, ?, ?)",
                 (time.time(), device_id, event, detail))
    conn.commit()
    conn.close()


def get_conn():
    # timeout avoids "database is locked" when the ingest thread and the
    # feature thread touch the file at the same moment
    return sqlite3.connect(DB_PATH, timeout=10)


def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS traffic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            received_at REAL NOT NULL,
            payload_size INTEGER NOT NULL,
            payload TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS features (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            computed_at REAL NOT NULL,
            window_seconds INTEGER NOT NULL,
            msgs_per_min REAL NOT NULL,
            avg_size REAL NOT NULL,
            max_size INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            avg_interval REAL            -- NULL when fewer than 2 messages in window
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            device_id TEXT NOT NULL,
            event TEXT NOT NULL,         -- 'quarantine' or 'release'
            detail TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_traffic_dev_time ON traffic (device_id, received_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_features_dev_time ON features (device_id, computed_at)")
    conn.commit()
    conn.close()


# ---------------------------------------------------------------- feature extraction

def compute_features(conn, device_id, now, window=WINDOW_SECONDS):
    """Compute one feature row for a device from the last `window` seconds of traffic."""
    rows = conn.execute(
        "SELECT received_at, payload_size FROM traffic "
        "WHERE device_id = ? AND received_at > ? AND received_at <= ? "
        "ORDER BY received_at",
        (device_id, now - window, now),
    ).fetchall()

    count = len(rows)
    if count == 0:
        return {
            "device_id": device_id, "computed_at": now, "window_seconds": window,
            "msgs_per_min": 0.0, "avg_size": 0.0, "max_size": 0,
            "total_bytes": 0, "avg_interval": None,
        }

    times = [r[0] for r in rows]
    sizes = [r[1] for r in rows]
    gaps = [b - a for a, b in zip(times, times[1:])]

    return {
        "device_id": device_id,
        "computed_at": now,
        "window_seconds": window,
        "msgs_per_min": round(count * 60.0 / window, 2),
        "avg_size": round(sum(sizes) / count, 1),
        "max_size": max(sizes),
        "total_bytes": sum(sizes),
        "avg_interval": round(sum(gaps) / len(gaps), 3) if gaps else None,
    }


def save_features(conn, f):
    conn.execute(
        "INSERT INTO features (device_id, computed_at, window_seconds, msgs_per_min, "
        "avg_size, max_size, total_bytes, avg_interval) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (f["device_id"], f["computed_at"], f["window_seconds"], f["msgs_per_min"],
         f["avg_size"], f["max_size"], f["total_bytes"], f["avg_interval"]),
    )


def feature_loop():
    """Background thread: every FEATURE_INTERVAL seconds, snapshot features for each device."""
    while True:
        time.sleep(FEATURE_INTERVAL)
        try:
            now = time.time()
            conn = get_conn()
            devices = [r[0] for r in conn.execute(
                "SELECT DISTINCT device_id FROM traffic WHERE received_at > ?",
                (now - DEVICE_LOOKBACK,),
            ).fetchall()]
            for device_id in devices:
                save_features(conn, compute_features(conn, device_id, now))
            conn.commit()
            conn.close()
        except Exception as exc:  # keep the thread alive no matter what
            print(f"[feature thread] error: {exc}")


FEATURE_COLUMNS = ["device_id", "computed_at", "window_seconds", "msgs_per_min",
                   "avg_size", "max_size", "total_bytes", "avg_interval"]


def row_to_dict(row):
    d = dict(zip(FEATURE_COLUMNS, row))
    d["computed_at_readable"] = datetime.fromtimestamp(d["computed_at"]).strftime("%H:%M:%S")
    return d


# ---------------------------------------------------------------- Step 1 endpoints

@app.route("/ingest", methods=["POST"])
def ingest():
    data = request.get_json(force=True)
    device_id = data.get("device_id", "unknown")

    # Quarantine check: blocked devices are rejected and NOT stored as traffic
    with quarantine_lock:
        entry = quarantined.get(device_id)
        if entry:
            entry["blocked"] += 1
            if entry["blocked"] == 1:
                print(f"[BLOCKED] {device_id} is quarantined, rejecting its messages")
            return jsonify({"status": "quarantined"}), 403

    payload_str = str(data)
    received_at = time.time()

    conn = get_conn()
    conn.execute(
        "INSERT INTO traffic (device_id, received_at, payload_size, payload) VALUES (?, ?, ?, ?)",
        (device_id, received_at, len(payload_str), payload_str),
    )
    conn.commit()
    conn.close()

    ts = datetime.fromtimestamp(received_at).strftime("%H:%M:%S")
    print(f"[{ts}] {device_id:10s} <- {data}")

    return jsonify({"status": "ok"}), 200


@app.route("/stats", methods=["GET"])
def stats():
    """Quick sanity check: messages per device in the last 60 seconds."""
    cutoff = time.time() - 60
    conn = get_conn()
    rows = conn.execute(
        "SELECT device_id, COUNT(*), AVG(payload_size) FROM traffic WHERE received_at > ? GROUP BY device_id",
        (cutoff,),
    ).fetchall()
    conn.close()

    result = {
        device_id: {"messages_last_60s": count, "avg_size": round(avg_size, 1)}
        for device_id, count, avg_size in rows
    }
    return jsonify(result), 200


# ---------------------------------------------------------------- Step 2 endpoints

@app.route("/features", methods=["GET"])
def features_latest():
    """Latest feature row for each device."""
    conn = get_conn()
    rows = conn.execute(
        f"SELECT {', '.join(FEATURE_COLUMNS)} FROM features "
        "WHERE id IN (SELECT MAX(id) FROM features GROUP BY device_id) "
        "ORDER BY device_id"
    ).fetchall()
    conn.close()
    return jsonify({r[0]: row_to_dict(r) for r in rows}), 200


@app.route("/features/history", methods=["GET"])
def features_history():
    device_id = request.args.get("device_id")
    limit = min(int(request.args.get("limit", 50)), 1000)
    query = f"SELECT {', '.join(FEATURE_COLUMNS)} FROM features"
    params = []
    if device_id:
        query += " WHERE device_id = ?"
        params.append(device_id)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    conn = get_conn()
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return jsonify([row_to_dict(r) for r in rows]), 200


@app.route("/features/export.csv", methods=["GET"])
def features_export():
    """All feature rows as CSV — this is the training dataset for Step 3."""
    conn = get_conn()
    rows = conn.execute(
        f"SELECT {', '.join(FEATURE_COLUMNS)} FROM features ORDER BY id"
    ).fetchall()
    conn.close()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(FEATURE_COLUMNS)
    writer.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=features.csv"})


# ---------------------------------------------------------------- Step 4 endpoints

@app.route("/quarantine", methods=["POST"])
def quarantine():
    data = request.get_json(force=True)
    device_id = data.get("device_id")
    if not device_id:
        return jsonify({"error": "device_id required"}), 400
    reason = data.get("reason", "flagged by detector")
    with quarantine_lock:
        if device_id not in quarantined:
            quarantined[device_id] = {"since": time.time(), "reason": reason, "blocked": 0}
            log_event(device_id, "quarantine", reason)
            print(f"[QUARANTINE] {device_id}: {reason}")
    return jsonify({"status": "quarantined", "device_id": device_id}), 200


@app.route("/quarantine", methods=["GET"])
def quarantine_list():
    with quarantine_lock:
        out = {d: {"since": datetime.fromtimestamp(e["since"]).strftime("%H:%M:%S"),
                   "reason": e["reason"], "messages_blocked": e["blocked"]}
               for d, e in quarantined.items()}
    return jsonify(out), 200


@app.route("/release/<device_id>", methods=["GET", "POST"])
def release(device_id):
    with quarantine_lock:
        entry = quarantined.pop(device_id, None)
    if entry:
        log_event(device_id, "release", f"{entry['blocked']} messages were blocked")
        print(f"[RELEASE] {device_id} released after {entry['blocked']} blocked messages")
        return jsonify({"status": "released", "device_id": device_id,
                        "messages_blocked": entry["blocked"]}), 200
    return jsonify({"status": "not quarantined", "device_id": device_id}), 200


@app.route("/events", methods=["GET"])
def events():
    conn = get_conn()
    rows = conn.execute("SELECT ts, device_id, event, detail FROM events ORDER BY id DESC LIMIT 100").fetchall()
    conn.close()
    return jsonify([{"time": datetime.fromtimestamp(r[0]).strftime("%H:%M:%S"),
                     "device_id": r[1], "event": r[2], "detail": r[3]} for r in rows]), 200


# ---------------------------------------------------------------- Step 5: dashboard

latest_scores = {}   # device_id -> {"score": float, "anomaly": bool, "time": "HH:MM:SS"}


@app.route("/scores", methods=["POST"])
def scores_post():
    data = request.get_json(force=True)
    latest_scores[data["device_id"]] = {
        "score": data["score"], "anomaly": bool(data["anomaly"]),
        "time": datetime.now().strftime("%H:%M:%S"),
    }
    return jsonify({"status": "ok"}), 200


@app.route("/scores", methods=["GET"])
def scores_get():
    return jsonify(latest_scores), 200


@app.route("/dashboard")
def dashboard():
    try:
        return send_file("dashboard.html")
    except FileNotFoundError:
        return "dashboard.html not found. Put it in the same folder as gateway.py.", 404


if __name__ == "__main__":
    init_db()
    threading.Thread(target=feature_loop, daemon=True).start()
    print("Gateway listening on http://localhost:5000")
    print("Devices should POST to /ingest")
    print("Live stats:      http://localhost:5000/stats")
    print("Live features:   http://localhost:5000/features")
    print("Quarantine list: http://localhost:5000/quarantine")
    print("DASHBOARD:       http://localhost:5000/dashboard")
    print(f"Feature rows are computed every {FEATURE_INTERVAL}s over a {WINDOW_SECONDS}s window")
    app.run(host="0.0.0.0", port=5000)
