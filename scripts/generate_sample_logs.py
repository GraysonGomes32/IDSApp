"""Regenerate the CSV files in sample_logs/.

The output is deterministic (fixed random seed) so tests can rely on it.

    python scripts/generate_sample_logs.py
"""

from __future__ import annotations

import csv
import os
import random
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "sample_logs")
HEADER = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "event_type", "username", "bytes"]
START = datetime(2026, 10, 15, 9, 0, 0)

WORKSTATIONS = [f"10.0.1.{n}" for n in range(10, 40)]
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"]
SERVERS = {"10.0.0.5": [22, 443], "10.0.0.8": [3389, 445], "10.0.0.12": [443, 80]}
EXTERNAL = ["93.184.216.34", "151.101.1.69", "142.250.72.14", "104.16.132.229"]


def row(ts, src, dst, dport, proto, etype, user="", nbytes="", sport=None, rng=None):
    sport = sport if sport is not None else (rng.randint(49152, 65535) if rng else "")
    return [ts.strftime("%Y-%m-%d %H:%M:%S"), src, sport, dst, dport, proto, etype, user, nbytes]


def baseline(rng: random.Random, minutes: int = 120) -> list[list]:
    rows = []
    for _ in range(minutes * 6):
        ts = START + timedelta(seconds=rng.randint(0, minutes * 60))
        src = rng.choice(WORKSTATIONS)
        kind = rng.random()
        if kind < 0.12:
            server = rng.choice(list(SERVERS))
            port = SERVERS[server][0]
            user = rng.choice(USERS)
            etype = "login_failure" if rng.random() < 0.08 else "login_success"
            rows.append(row(ts, src, server, port, "TCP", etype, user, "", rng=rng))
        elif kind < 0.55:
            rows.append(row(ts, src, rng.choice(EXTERNAL), rng.choice([443, 443, 80]), "TCP",
                            "connection", "", rng.randint(800, 250_000), rng=rng))
        elif kind < 0.75:
            rows.append(row(ts, src, "10.0.0.2", 53, "UDP", "connection", "", rng.randint(60, 512), rng=rng))
        elif kind < 0.97:
            server = rng.choice(list(SERVERS))
            rows.append(row(ts, src, server, rng.choice(SERVERS[server]), "TCP", "connection", "",
                            rng.randint(500, 90_000), rng=rng))
        else:
            rows.append(row(ts, src, rng.choice(list(SERVERS)), rng.choice([23, 21, 8080]), "TCP",
                            "connection_denied", "", 0, rng=rng))
    return rows


def attacks(rng: random.Random) -> list[list]:
    rows = []
    # 1. SSH brute force that eventually succeeds (CRITICAL).
    t = START + timedelta(minutes=23)
    for i in range(30):
        t += timedelta(seconds=rng.randint(2, 5))
        rows.append(row(t, "203.0.113.45", "10.0.0.5", 22, "TCP", "login_failure",
                        rng.choice(["admin", "root", "administrator", "admin"]), "", rng=rng))
    rows.append(row(t + timedelta(seconds=9), "203.0.113.45", "10.0.0.5", 22, "TCP", "login_success", "admin", "", rng=rng))

    # 2. Slow RDP password guessing that never succeeds (MEDIUM).
    t = START + timedelta(minutes=48)
    for i in range(6):
        t += timedelta(seconds=rng.randint(25, 40))
        rows.append(row(t, "198.51.100.23", "10.0.0.8", 3389, "TCP", "login_failure", "bob", "", rng=rng))

    # 3. Port scan of two servers (CRITICAL: wide and multi-host).
    t = START + timedelta(minutes=67)
    ports = list(range(1, 121))
    rng.shuffle(ports)
    for p in ports:
        t += timedelta(milliseconds=rng.randint(150, 300))
        open_port = p in (22, 80, 443)
        rows.append(row(t, "45.33.32.156", "10.0.0.5", p, "TCP",
                        "connection" if open_port else "connection_denied", "", 0, rng=rng))
    t += timedelta(seconds=5)
    for p in [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 993, 995, 1433, 3306, 3389, 5900, 8080]:
        t += timedelta(milliseconds=rng.randint(150, 300))
        rows.append(row(t, "45.33.32.156", "10.0.0.8", p, "TCP",
                        "connection" if p in (445, 3389) else "connection_denied", "", 0, rng=rng))

    # 4. Internal host pushing a burst of traffic to one external address (HIGH volume).
    t = START + timedelta(minutes=95)
    for i in range(600):
        t += timedelta(milliseconds=rng.randint(60, 90))
        rows.append(row(t, "10.0.1.77", "185.220.101.4", 443, "TCP", "connection", "",
                        rng.randint(400_000, 900_000), rng=rng))
    return rows


def write(name: str, rows: list[list]) -> None:
    rows.sort(key=lambda r: r[0])
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADER)
        writer.writerows(rows)
    print(f"wrote {path} ({len(rows)} rows)")


def write_invalid() -> None:
    path = os.path.join(OUT_DIR, "sample_invalid_rows.csv")
    content = """timestamp,src_ip,src_port,dst_ip,dst_port,protocol,event_type,username,bytes
2026-10-15 09:00:01,10.0.1.10,50123,10.0.0.5,22,TCP,login_success,alice,
2026-10-15 09:00:02,10.0.1.11,50124,10.0.0.5,22,TCP,login_failure,bob,
not-a-date,10.0.1.12,50125,10.0.0.5,22,TCP,login_success,carol,
2026-10-15 09:00:04,999.10.1.13,50126,10.0.0.5,22,TCP,login_success,dave,
2026-10-15 09:00:05,10.0.1.14,50127,10.0.0.5,70000,TCP,connection,,1200
2026-10-15 09:00:06,10.0.1.15,50128,10.0.0.5,443,TCP,teleport,,1200
2026-10-15 09:00:07,10.0.1.16,50129,10.0.0.5,abc,TCP,connection,,1200
2026-10-15 09:00:08,10.0.1.17,50130,10.0.0.5
2026-10-15 09:00:09,10.0.1.18,50131,10.0.0.12,443,TCP,connection,,5300
2026-10-15 09:00:10,10.0.1.19,50132,10.0.0.12,443,TCP,connection,,-5
"""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        fh.write(content)
    print(f"wrote {path}")


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    write("sample_normal.csv", baseline(random.Random(7)))
    rng = random.Random(42)
    write("sample_attack.csv", baseline(rng) + attacks(rng))
    write_invalid()


if __name__ == "__main__":
    main()
