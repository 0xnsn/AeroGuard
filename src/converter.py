"""AeroGuard converter: flatten decoded JSONL files into one CSV table."""
import argparse
import csv
import json
from pathlib import Path

COLUMNS = [
    "flight_id", "scenario", "ts", "frame_no", "direction",
    "src_ip", "src_port", "dst_ip", "dst_port", "mav_version",
    "sysid", "compid", "seq", "msgid", "msg_type", "signed",
]


def main():
    ap = argparse.ArgumentParser(description="Merge decoded JSONL files into one CSV")
    ap.add_argument("inputs", nargs="+", help="decoded .jsonl files")
    ap.add_argument("--out", required=True, help="output .csv path")
    args = ap.parse_args()

    rows = 0
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for path in args.inputs:
            with open(path, encoding="utf-8") as src:
                for line in src:
                    writer.writerow(json.loads(line))
                    rows += 1
            print(f"{Path(path).name}: done")

    print(f"rows written: {rows} -> {args.out}")


if __name__ == "__main__":
    main()
    