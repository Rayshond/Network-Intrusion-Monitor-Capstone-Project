"""
evaluate.py - Step 6: measure how well the detector works.

Runs the gateway's real feature code and the detector's real scoring logic on
simulated traffic in *simulated time* (so hours of traffic take seconds), then
reports detection rate, false positives and detection latency per attack type.

Put it next to gateway.py and detector.py, then:
    python3 evaluate.py            # 30 trials per scenario, writes results.csv
    python3 evaluate.py --trials 50

Nothing here touches traffic.db, model.pkl or a running gateway.
"""

import argparse
import csv
import random
import sqlite3
import statistics
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

import detector as det           # reuse FEATURES, RANGE_FACTOR, THRESHOLD_MARGIN, WARMUP_SECONDS
from gateway import compute_features, FEATURE_INTERVAL

DEVICES = ["esp32-01", "esp32-02", "esp32-03"]
TRAIN_MIN = 15          # minutes of clean traffic used for training
TEST_MIN = 30           # minutes per test run
ATTACK_START = 600      # attack begins 10 min into the test run (seconds)
TARGET = "esp32-02"


# ----------------------------------------------------------------- traffic generation

def reading(device, t, extra=0):
    p = {"device_id": device, "temp": round(70 + random.uniform(-2, 2), 1),
         "humidity": round(43 + random.uniform(-3, 3), 1), "timestamp": t}
    if extra:
        p["junk"] = "X" * extra
    return len(str(p))


def normal_msgs(device, duration):
    """(time, size) pairs for a normal device: one reading every 5 s +/- 1.5 s."""
    out, t = [], random.uniform(0, 5)
    while t < duration:
        out.append((t, reading(device, t)))
        t += 5 + random.uniform(-1.5, 1.5)
    return out


def attack_msgs(kind, device, start, duration):
    """Messages for the attacked device: normal until `start`, then the attack."""
    out = [m for m in normal_msgs(device, start)]
    t = start
    while t < duration:
        if kind == "burst+oversized":      # the simulator's attack: 20 msg/s, 500-2000 B junk
            out.append((t, reading(device, t, random.randint(500, 2000)))); t += 0.05
        elif kind == "burst only":         # 10 msg/s, normal size
            out.append((t, reading(device, t))); t += 0.1
        elif kind == "oversized only":     # normal rate, 500-2000 B junk
            out.append((t, reading(device, t, random.randint(500, 2000)))); t += 5 + random.uniform(-1.5, 1.5)
        elif kind == "moderate flood":     # 1 msg/s (5x normal), normal size
            out.append((t, reading(device, t))); t += 1
        elif kind == "low and slow x2":    # double the normal rate
            out.append((t, reading(device, t))); t += 2.5 + random.uniform(-0.75, 0.75)
        elif kind == "slow ramp":          # rate climbs from normal to 20 msg/s over 10 min
            frac = min(1.0, (t - start) / 600)
            gap = (5 + random.uniform(-1.5, 1.5)) * (1 - frac) + 0.05 * frac
            out.append((t, reading(device, t, int(frac * 1000)))); t += max(gap, 0.05)
        elif kind == "device goes silent": # stops sending
            break
        else:
            raise ValueError(kind)
    return out


def features_over_time(msgs, device, duration):
    """Feature row every 5 s, computed by the gateway's own compute_features()."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE traffic (id INTEGER PRIMARY KEY, device_id TEXT, "
                 "received_at REAL, payload_size INTEGER, payload TEXT)")
    conn.executemany("INSERT INTO traffic (device_id, received_at, payload_size, payload) "
                     "VALUES (?, ?, ?, '')", [(device, t, s) for t, s in msgs])
    rows, t = [], FEATURE_INTERVAL
    while t <= duration:
        rows.append(compute_features(conn, device, t))
        t += FEATURE_INTERVAL
    conn.close()
    return rows


# ----------------------------------------------------------------- the detector

def train_model(seed):
    random.seed(seed)
    frames = []
    for d in DEVICES:
        rows = features_over_time(normal_msgs(d, TRAIN_MIN * 60), d, TRAIN_MIN * 60)
        df = pd.DataFrame(rows)
        df = df[df["computed_at"] >= det.WARMUP_SECONDS].dropna(subset=det.FEATURES)
        frames.append(df)
    df = pd.concat(frames)
    model = IsolationForest(n_estimators=200, random_state=42).fit(df[det.FEATURES])
    scores = model.decision_function(df[det.FEATURES])
    return {"model": model, "threshold": float(scores.min() - det.THRESHOLD_MARGIN),
            "lo": df[det.FEATURES].min().to_dict(), "hi": df[det.FEATURES].max().to_dict()}


def flagged_times(saved, rows):
    """Times at which the detector (same logic as detector.watch) says ANOMALY."""
    valid = [r for r in rows if r["avg_interval"] is not None]
    if not valid:
        return []
    X = pd.DataFrame([[r[c] for c in det.FEATURES] for r in valid], columns=det.FEATURES)
    scores = saved["model"].decision_function(X)
    hits = []
    for r, s in zip(valid, scores):
        out = any(r[c] < saved["lo"][c] / det.RANGE_FACTOR if c == "avg_interval"
                  else r[c] > saved["hi"][c] * det.RANGE_FACTOR for c in det.FEATURES)
        if s < saved["threshold"] or out:
            hits.append(r["computed_at"])
    return hits


# ----------------------------------------------------------------- experiments

ATTACKS = ["burst+oversized", "burst only", "oversized only", "moderate flood",
           "low and slow x2", "slow ramp", "device goes silent"]


def run(trials):
    results, clean = [], []
    for i in range(trials):
        saved = train_model(1000 + i)
        random.seed(5000 + i)
        dur = TEST_MIN * 60

        # clean run: every device behaves normally -> any flag is a false positive
        for d in DEVICES:
            hits = flagged_times(saved, features_over_time(normal_msgs(d, dur), d, dur)
                                 )
            hits = [h for h in hits if h >= det.WARMUP_SECONDS]
            clean.append({"trial": i, "device": d, "false_alerts": len(hits),
                          "first_flag_s": hits[0] if hits else "", "minutes": TEST_MIN})

        # attack runs
        for kind in ATTACKS:
            rows = features_over_time(attack_msgs(kind, TARGET, ATTACK_START, dur), TARGET, dur)
            hits = [h for h in flagged_times(saved, rows) if h >= det.WARMUP_SECONDS]
            before = [h for h in hits if h < ATTACK_START]
            after = [h for h in hits if h > ATTACK_START]
            results.append({"trial": i, "attack": kind, "detected": bool(after),
                            "latency_s": (after[0] - ATTACK_START) if after else "",
                            "flagged_before_attack": bool(before)})
    return results, clean


def summarize(results, clean):
    df = pd.DataFrame(results)
    print("\n=== Detection by attack type ===")
    print(f"{'attack':20s} {'detected':>10s} {'median latency':>15s} {'max latency':>12s}")
    table = []
    for kind in ATTACKS:
        g = df[df["attack"] == kind]
        rate = g["detected"].mean()
        lat = pd.to_numeric(g["latency_s"], errors="coerce").dropna()
        med = f"{lat.median():.0f} s" if len(lat) else "-"
        mx = f"{lat.max():.0f} s" if len(lat) else "-"
        print(f"{kind:20s} {rate*100:9.0f}% {med:>15s} {mx:>12s}")
        table.append((kind, rate, lat.median() if len(lat) else None, lat.max() if len(lat) else None))
    c = pd.DataFrame(clean)
    hours = c["minutes"].sum() / 60
    print("\n=== False positives (clean traffic only) ===")
    print(f"device-runs: {len(c)}   hours of normal traffic: {hours:.1f}")
    print(f"runs with at least one false alert: {(c['false_alerts'] > 0).mean()*100:.1f}%")
    print(f"false alerts per device-hour: {c['false_alerts'].sum() / hours:.3f}")
    return table


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=30)
    args = ap.parse_args()
    results, clean = run(args.trials)
    summarize(results, clean)
    for name, rows in (("results.csv", results), ("clean_results.csv", clean)):
        with open(name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader(); w.writerows(rows)
    print("\nSaved results.csv and clean_results.csv")


if __name__ == "__main__":
    main()
