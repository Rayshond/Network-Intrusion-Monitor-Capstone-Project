"""
simulator.py — your "digital twin" ESP32s for the IoT capstone project.

Spins up a few fake devices, each sending small JSON messages to the
gateway at a normal, slightly-jittered interval. Pass --attack to make
one device suddenly go haywire (burst traffic + oversized payloads),
so you can see what an "anomaly" looks like once the detector exists.

Run (in a second terminal, after gateway.py is running):
    pip install requests --break-system-packages
    python simulator.py            # normal traffic only
    python simulator.py --attack   # esp32-02 goes rogue after ~15s
"""

import argparse
import random
import threading
import time
import requests

GATEWAY_URL = "http://localhost:5000/ingest"


def normal_device_loop(device_id, interval=5, jitter=1.5):
    """Sends a small sensor reading every `interval` seconds (+/- jitter)."""
    while True:
        payload = {
            "device_id": device_id,
            "temp": round(70 + random.uniform(-2, 2), 1),
            "humidity": round(43 + random.uniform(-3, 3), 1),
            "timestamp": time.time(),
        }
        try:
            requests.post(GATEWAY_URL, json=payload, timeout=2)
        except requests.exceptions.ConnectionError:
            print(f"{device_id}: gateway not reachable, retrying...")
        time.sleep(interval + random.uniform(-jitter, jitter))


def attacking_device_loop(device_id, delay_before_attack=15):
    """Starts normal, then switches to burst/oversized traffic to simulate a compromise."""
    start = time.time()
    attacking = False

    while True:
        if not attacking and time.time() - start > delay_before_attack:
            attacking = True
            print(f"\n*** {device_id} is now behaving anomalously ***\n")

        if attacking:
            # Burst mode: rapid-fire, oversized messages
            payload = {
                "device_id": device_id,
                "temp": round(70 + random.uniform(-2, 2), 1),
                "humidity": round(43 + random.uniform(-3, 3), 1),
                "timestamp": time.time(),
                "junk": "X" * random.randint(500, 2000),  # oversized payload
            }
            try:
                requests.post(GATEWAY_URL, json=payload, timeout=2)
            except requests.exceptions.ConnectionError:
                pass
            time.sleep(0.05)  # ~20 messages/sec instead of ~1 every 5 sec
        else:
            payload = {
                "device_id": device_id,
                "temp": round(70 + random.uniform(-2, 2), 1),
                "humidity": round(43 + random.uniform(-3, 3), 1),
                "timestamp": time.time(),
            }
            try:
                requests.post(GATEWAY_URL, json=payload, timeout=2)
            except requests.exceptions.ConnectionError:
                pass
            time.sleep(5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", action="store_true", help="make esp32-02 go rogue after ~15s")
    args = parser.parse_args()

    devices = ["esp32-01", "esp32-02", "esp32-03"]
    threads = []

    for device_id in devices:
        if args.attack and device_id == "esp32-02":
            t = threading.Thread(target=attacking_device_loop, args=(device_id,), daemon=True)
        else:
            t = threading.Thread(target=normal_device_loop, args=(device_id,), daemon=True)
        threads.append(t)
        t.start()

    print(f"Simulating {len(devices)} devices" + (" (esp32-02 will attack after ~15s)" if args.attack else ""))
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
