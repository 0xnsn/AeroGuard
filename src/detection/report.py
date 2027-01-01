"""Human-readable analyst report from an AeroGuard alert feed (JSONL)."""
import argparse
import json
from collections import defaultdict

from src.detection.severity import SECURITY_SEVERITIES as SECURITY

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "warning": 4, "info": 5}


def load(path):
    by_flight = defaultdict(list)
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                a = json.loads(line)
                by_flight[a["flight_id"]].append(a)
    return by_flight


def show(alerts, title):
    if not alerts:
        return
    print(f"  {title}")
    for a in sorted(alerts, key=lambda a: (ORDER.get(a["severity"], 9), a["frame_no"])):
        print(f"    [{a['severity']:8}] {a['rule']:30} frame {a['frame_no']:<8} {a['detail']}")
        print(f"               source {a['src']} "
              f"(sysid/compid {a['sysid']}/{a['compid']}, {a['msg_type']})")


def main():
    p = argparse.ArgumentParser(description="Readable report from an AeroGuard alert feed")
    p.add_argument("alerts", nargs="?", default="data/alerts/alarms.jsonl")
    args = p.parse_args()

    by_flight = load(args.alerts)
    grand_sec = grand_ops = 0
    for flight in sorted(by_flight):
        items = by_flight[flight]
        sec = [a for a in items if a["severity"] in SECURITY]
        ops = [a for a in items if a["severity"] not in SECURITY]
        grand_sec += len(sec)
        grand_ops += len(ops)
        tag = "SECURITY INCIDENT" if sec else "clean"
        print(f"\n=== {flight} === [{tag}]  {len(sec)} security / {len(ops)} operational")
        show(sec, "security alerts (investigate):")
        show(ops, "operational events (context, not an attack):")
    print(f"\n{'-' * 70}")
    print(f"total: {grand_sec} security alert(s), {grand_ops} operational event(s)")
    print("To investigate: open the flight pcap in Wireshark, Go to packet by frame number.")


if __name__ == "__main__":
    main()
