"""
detector.py — Step 3: anomaly detector for the IoT capstone project.

It learns what NORMAL device traffic looks like (from the feature rows the
gateway saves), then scores live feature rows. Rows that look unlike normal
get flagged as anomalies.

Run it in two stages, from the same folder as traffic.db:

    python3 detector.py train     # learn from normal traffic, saves model.pkl
    python3 detector.py watch     # score live traffic from the gateway

Install once:
    pip3 install scikit-learn pandas requests --user
"""

import pickle
import sqlite3
import sys
import time

import pandas as pd
import requests
from sklearn.ensemble import IsolationForest

DB_PATH = "traffic.db"
MODEL_PATH = "model.pkl"
GATEWAY = "http://localhost:5000"

# The numbers the model looks at (all computed by the gateway in Step 2)
FEATURES = ["msgs_per_min", "avg_size", "max_size", "avg_interval"]

WARMUP_SECONDS = 60   # skip each device's first minute: the window isn't full yet
RANGE_FACTOR = 3        # a value this many times beyond the normal range is anomalous
THRESHOLD_MARGIN = 0.05  # how far below the worst normal score counts as anomalous
CHECK_EVERY = 5       # seconds between checks in watch mode


def load_training_data():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    df = pd.read_sql_query(
        "SELECT device_id, computed_at, " + ", ".join(FEATURES) + " FROM features", conn
    )
    conn.close()
    if df.empty:
        sys.exit("No feature rows found. Run gateway.py and simulator.py (no --attack) first.")

    # drop each device's warm-up period and rows with missing values
    first_seen = df.groupby("device_id")["computed_at"].transform("min")
    df = df[df["computed_at"] >= first_seen + WARMUP_SECONDS]
    return df.dropna(subset=FEATURES)


def train():
    df = load_training_data()
    if len(df) < 30:
        sys.exit(f"Only {len(df)} usable rows. Let the normal run go longer (10+ minutes).")

    # Safety check: training data must be normal. A 20 msg/s burst is ~1200 msgs/min, ~1300 bytes.
    if df["msgs_per_min"].max() > 30 or df["avg_size"].max() > 300:
        sys.exit("Training data contains attack traffic (unusually high rate or message size).\n"
                 "Delete traffic.db, restart the gateway, and run the simulator WITHOUT --attack.")

    model = IsolationForest(n_estimators=200, random_state=42)
    model.fit(df[FEATURES])

    scores = model.decision_function(df[FEATURES])
    # Alert threshold: a little below the lowest score seen in normal training data,
    # so ordinary jitter (like 14 msgs/min instead of 12) is not flagged.
    threshold = float(scores.min() - THRESHOLD_MARGIN)

    with open(MODEL_PATH, "wb") as f:
        pickle.dump({"model": model, "threshold": threshold,
                     "lo": df[FEATURES].min().to_dict(), "hi": df[FEATURES].max().to_dict()}, f)

    print(f"Trained on {len(df)} normal rows from {df['device_id'].nunique()} devices.")
    print(f"Normal scores range {scores.min():.3f} to {scores.max():.3f}")
    print(f"Alert threshold: {threshold:.3f} (scores below this are anomalies)")
    print(f"Saved model to {MODEL_PATH}")


def quarantine(device_id, score, row):
    """Step 4: ask the gateway to block the flagged device."""
    reason = (f"anomaly score {score:+.3f}, {row['msgs_per_min']:.0f} msgs/min, "
              f"{row['avg_size']:.0f}B avg")
    try:
        requests.post(f"{GATEWAY}/quarantine",
                      json={"device_id": device_id, "reason": reason}, timeout=3)
        quarantined_here.add(device_id)
        print(f"   *** RESPONSE: {device_id} quarantined, its messages are now blocked ***")
    except requests.exceptions.RequestException:
        print(f"   !!! could not reach gateway to quarantine {device_id}")


quarantined_here = set()   # devices this detector has already blocked


def watch():
    try:
        with open(MODEL_PATH, "rb") as f:
            saved = pickle.load(f)
        model, threshold = saved["model"], saved["threshold"]
        lo, hi = saved["lo"], saved["hi"]
    except FileNotFoundError:
        sys.exit("No model.pkl yet. Run: python3 detector.py train")

    print("Watching live traffic. Press Ctrl+C to stop.\n")
    flagged = set()
    while True:
        try:
            latest = requests.get(f"{GATEWAY}/features", timeout=3).json()
        except requests.exceptions.RequestException:
            print("Gateway not reachable, retrying...")
            time.sleep(CHECK_EVERY)
            continue

        # sync with the gateway: if you released a device, start watching it again
        try:
            blocked_now = set(requests.get(f"{GATEWAY}/quarantine", timeout=3).json())
            quarantined_here.intersection_update(blocked_now)
            flagged.intersection_update(blocked_now)
        except requests.exceptions.RequestException:
            blocked_now = set()

        for device_id, row in sorted(latest.items()):
            if device_id in blocked_now:
                print(f"[{row['computed_at_readable']}] {device_id:10s} QUARANTINED (messages blocked)")
                continue
            if row["avg_interval"] is None:
                continue  # not enough messages yet
            x = pd.DataFrame([[row[c] for c in FEATURES]], columns=FEATURES)
            score = model.decision_function(x)[0]
            # IsolationForest cannot "see" how far OUTSIDE its training range a value is,
            # so a second check catches values far beyond anything seen in normal traffic.
            # (Too-high rate/size, or gaps between messages far shorter than normal.
            # Silence is not flagged: a quiet device is not the attack we look for.)
            out_of_range = any(
                row[c] < lo[c] / RANGE_FACTOR if c == "avg_interval" else row[c] > hi[c] * RANGE_FACTOR
                for c in FEATURES
            )
            is_anomaly = score < threshold or out_of_range
            status = "ANOMALY" if is_anomaly else "normal"
            print(f"[{row['computed_at_readable']}] {device_id:10s} {status:8s} "
                  f"score={score:+.3f}  rate={row['msgs_per_min']:.0f}/min  "
                  f"size={row['avg_size']:.0f}B")
            try:  # Step 5: report the score so the dashboard can show it
                requests.post(f"{GATEWAY}/scores", timeout=2, json={
                    "device_id": device_id, "score": round(float(score), 3), "anomaly": bool(is_anomaly)})
            except requests.exceptions.RequestException:
                pass
            if is_anomaly and device_id not in flagged:
                flagged.add(device_id)
                print(f"   *** ALERT: {device_id} flagged at {row['computed_at_readable']} ***")
                quarantine(device_id, score, row)
            elif not is_anomaly:
                flagged.discard(device_id)
        print()
        time.sleep(CHECK_EVERY)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("train", "watch"):
        sys.exit("Usage: python3 detector.py train | watch")
    try:
        train() if sys.argv[1] == "train" else watch()
    except KeyboardInterrupt:
        print("\nStopped.")
