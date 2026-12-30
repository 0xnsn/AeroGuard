"""AeroGuard decoder: read a pcap file, decode MAVLink, write one JSON line per message."""
import argparse
import json
from collections import Counter

from src.mavlink_gen import px4_dialect as mavlink
from scapy.all import IP, UDP, PcapReader

PX4_PORT = 18570  # PX4 MAVLink endpoint; direction is decided by IP and port together


def decode_pcap(path, px4_ip, flight_id, scenario):
    """Yield one record (dict) per decoded MAVLink message."""
    parsers = {}  # one parser per source (ip, port), so streams never mix

    for frame_no, pkt in enumerate(PcapReader(path), start=1):
        if IP not in pkt or UDP not in pkt:
            continue

        src = (pkt[IP].src, pkt[UDP].sport)
        if src not in parsers:
            parser = mavlink.MAVLink(None)
            parser.robust_parsing = True  # bad bytes become BAD_DATA, not a crash
            parsers[src] = parser

        msgs = parsers[src].parse_buffer(bytes(pkt[UDP].payload)) or []
        for msg in msgs:
            header = msg.get_header()
            raw = msg.get_msgbuf()
            fields = msg.to_dict()
            fields.pop("mavpackettype", None)

            yield {
                "ts": float(pkt.time),
                "frame_no": frame_no,  # pointer back to the raw packet in the pcap
                "direction": "from_px4" if (pkt[IP].src, pkt[UDP].sport) == (px4_ip, PX4_PORT) else "to_px4",
                "src_ip": pkt[IP].src,
                "src_port": pkt[UDP].sport,
                "dst_ip": pkt[IP].dst,
                "dst_port": pkt[UDP].dport,
                "mav_version": 2 if raw and raw[0] == 0xFD else 1,
                "sysid": header.srcSystem,
                "compid": header.srcComponent,
                "seq": header.seq,
                "msgid": msg.get_msgId(),
                "msg_type": msg.get_type(),
                "signed": bool(msg.get_signed()),
                "fields": fields,
                "flight_id": flight_id,
                "scenario": scenario,
            }


def main():
    ap = argparse.ArgumentParser(description="Decode MAVLink traffic from a pcap file to JSONL")
    ap.add_argument("pcap", help="path to the .pcap file")
    ap.add_argument("--px4-ip", required=True, help="IP address of the PX4 host (WSL)")
    ap.add_argument("--out", required=True, help="output .jsonl path")
    ap.add_argument("--flight-id", required=True, help="unique name of this recording")
    ap.add_argument("--scenario", required=True, help="label, e.g. idle, takeoff_hold_land")
    args = ap.parse_args()

    counts = Counter()
    with open(args.out, "w", encoding="utf-8") as f:
        for rec in decode_pcap(args.pcap, args.px4_ip, args.flight_id, args.scenario):
            f.write(json.dumps(rec, default=str) + "\n")
            counts[(rec["direction"], rec["msg_type"])] += 1

    print(f"messages written: {sum(counts.values())} -> {args.out}")
    for (direction, msg_type), n in sorted(counts.items()):
        print(f"{direction:9} {msg_type:30} {n}")


if __name__ == "__main__":
    main()