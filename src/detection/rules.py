"""Rule-based detection over decoded MAVLink messages (JSONL)."""
import argparse
import json

from src.detection.allowlist import Allowlist

CRITICAL_COMMANDS = {
    20: "NAV_RETURN_TO_LAUNCH", 21: "NAV_LAND", 22: "NAV_TAKEOFF",
    176: "DO_SET_MODE", 185: "DO_FLIGHTTERMINATION", 246: "PREFLIGHT_REBOOT_SHUTDOWN",
    300: "MISSION_START", 400: "COMPONENT_ARM_DISARM",
}
CRITICAL_MESSAGES = {"SET_MODE", "MISSION_COUNT", "MISSION_ITEM_INT", "MISSION_CLEAR_ALL"}
ARMED_BY_EVENT = 9489139       # commander_armed_by (lower 24 bits of the EVENT id)
ARM_REASON_EXTERNAL = 4        # arm_disarm_reason_t.command_external
SEQ_GAP_LIMIT = 20
SESSION_RESET_S = 2.0
HEARTBEAT_TIMEOUT_S = 3.0
ARM_MATCH_WINDOW_S = 3.0
CAPTURE_GAP_S = 3.0


def critical_name(m):
    """Return a readable name if this message can change what the vehicle does."""
    t = m["msg_type"]
    if t in CRITICAL_MESSAGES:
        return t
    if t in ("COMMAND_LONG", "COMMAND_INT"):
        cmd = m["fields"].get("command")
        if cmd in CRITICAL_COMMANDS:
            return f"{t}:{CRITICAL_COMMANDS[cmd]}"
    return None


class RuleEngine:
    def __init__(self, allowlist):
        self.al = allowlist
        self.seq = {}            # stream -> (last_seq, last_ts)
        self.last_hb = {}        # approved GCS name -> last heartbeat ts
        self.armed = False
        self.last_arm_cmd_ts = None
        self.last_any = None
        self.blind_total = 0.0   # seconds the sensor saw nothing at all
        self.fired = {}          # (rule, key) -> count, used to avoid alert floods

    def alert(self, m, rule, severity, key, detail):
        k = (rule, key)
        self.fired[k] = self.fired.get(k, 0) + 1
        if self.fired[k] > 1:
            return None
        return {"ts": m["ts"], "frame_no": m["frame_no"], "flight_id": m.get("flight_id"),
                "rule": rule, "severity": severity, "src": f'{m["src_ip"]}:{m["src_port"]}',
                "sysid": m["sysid"], "compid": m["compid"], "msg_type": m["msg_type"],
                "detail": detail}

    def process(self, m):
        out = []
        # R0: sensor health, the capture itself went silent
        if self.last_any is not None and m["ts"] - self.last_any > CAPTURE_GAP_S:
            gap = m["ts"] - self.last_any
            self.blind_total += gap
            out.append(self.alert(m, "R0_capture_gap", "warning", m["frame_no"],
                                  f"no traffic captured for {gap:.1f} s (sensor or host paused)"))
        self.last_any = m["ts"]
        status, entry = self.al.match(m["sysid"], m["compid"], m["src_ip"], m["src_port"])
        ident = f'{m["sysid"]}/{m["compid"]}'
        src = (m["src_ip"], m["src_port"])
        crit = critical_name(m) if m["direction"] == "to_px4" else None

        # R1 / R2: who is talking, and from where
        if status == "unknown_identity":
            out.append(self.alert(m, "R1_unknown_source", "high", (ident, src),
                                  f"unapproved identity {ident}"))
        elif status == "wrong_endpoint":
            out.append(self.alert(m, "R2_identity_spoof", "critical", (ident, src),
                                  f'{ident} belongs to {entry["name"]} but came from {src[0]}:{src[1]}'))

        # R4: what is being said, and is this source allowed to say it
        if crit and status != "ok":
            out.append(self.alert(m, "R4_critical_from_untrusted", "critical", (ident, src, crit),
                                  f"{crit} from untrusted source"))
        elif status == "ok" and not self.al.is_allowed(entry, m["msg_type"]):
            out.append(self.alert(m, "R4_role_violation", "high" if crit else "medium",
                                  (entry["name"], m["msg_type"]),
                                  f'{entry["role"]} {entry["name"]} may not send {m["msg_type"]}'))
        elif crit and self.armed:
            out.append(self.alert(m, "R4_inflight_command_audit", "info", (ident, crit, m["frame_no"]),
                                  f"{crit} while armed"))

        # R3: sequence continuity per stream
        stream = (m["src_ip"], m["src_port"], m["sysid"], m["compid"])
        prev = self.seq.get(stream)
        if prev and m["ts"] - prev[1] <= SESSION_RESET_S:
            diff = (m["seq"] - prev[0]) % 256
            if diff == 0:
                out.append(self.alert(m, "R3_seq_duplicate", "medium", stream,
                                      f'seq {m["seq"]} repeated'))
            elif diff > SEQ_GAP_LIMIT:
                out.append(self.alert(m, "R3_seq_jump", "low", stream,
                                      f'seq {prev[0]} -> {m["seq"]}'))
        self.seq[stream] = (m["seq"], m["ts"])

        # R5 and vehicle state from heartbeats
        if m["msg_type"] == "HEARTBEAT" and status == "ok":
            if entry.get("role") == "gcs":
                last = self.last_hb.get(entry["name"])
                if last is not None:
                    seen_gap = m["ts"] - last[0] - (self.blind_total - last[1])
                    if seen_gap > HEARTBEAT_TIMEOUT_S:
                        out.append(self.alert(m, "R5_gcs_heartbeat_gap", "medium",
                                              (entry["name"], m["frame_no"]),
                                              f'no heartbeat from {entry["name"]} for {seen_gap:.1f} s '
                                              f'while the sensor was watching'))
                self.last_hb[entry["name"]] = (m["ts"], self.blind_total)
            elif entry.get("role") == "vehicle":
                self.armed = bool(m["fields"].get("base_mode", 0) & 128)

        # R6: an external arm must match an arm command from an approved source
        f = m.get("fields", {})
        if (status == "ok" and m["msg_type"] in ("COMMAND_LONG", "COMMAND_INT")
                and f.get("command") == 400 and f.get("param1") == 1):
            self.last_arm_cmd_ts = m["ts"]
        if (m["msg_type"] == "EVENT" and m["direction"] == "from_px4"
                and f["id"] & 0xFFFFFF == ARMED_BY_EVENT
                and f["arguments"][0] == ARM_REASON_EXTERNAL):
            if self.last_arm_cmd_ts is None or m["ts"] - self.last_arm_cmd_ts > ARM_MATCH_WINDOW_S:
                out.append(self.alert(m, "R6_unexplained_external_arm", "critical", m["frame_no"],
                                      "armed by external command, no approved arm command seen"))

        return [a for a in out if a]


def main():
    p = argparse.ArgumentParser(description="Run AeroGuard rules on decoded JSONL files")
    p.add_argument("jsonl", nargs="+")
    p.add_argument("--allowlist", default="config/allowlist.yaml")
    p.add_argument("--out", help="write alerts as JSONL")
    args = p.parse_args()

    al = Allowlist(args.allowlist)
    out = open(args.out, "w") if args.out else None
    total = 0
    for path in args.jsonl:
        engine = RuleEngine(al)  # fresh state for every flight
        with open(path) as fh:
            for i, line in enumerate(fh):
                if i % 1000 == 0:
                    al.reload_if_changed()
                for a in engine.process(json.loads(line)):
                    total += 1
                    if out:
                        out.write(json.dumps(a) + "\n")
                    print(f'[{a["severity"]:8}] {a["flight_id"]} frame {a["frame_no"]} '
                          f'{a["rule"]}: {a["detail"]}')
        for (rule, key), n in engine.fired.items():
            if n > 1:
                print(f"    {rule} repeated {n} times for {key}")
    print(f"alerts: {total}")
    if out:
        out.close()


if __name__ == "__main__":
    main()
