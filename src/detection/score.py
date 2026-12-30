"""Summarize detection results: security alerts vs operational events per flight."""
import argparse
import glob
import json
from collections import Counter

from src.detection.allowlist import Allowlist
from src.detection.rules import RuleEngine

ATTACK_PREFIX = "attack_"
SECURITY = {"critical", "high"}          # a real attack signal
OPERATIONAL = {"medium", "warning", "info"}  # a real event, not an attack


def run(path, al):
    engine = RuleEngine(al)
    sev = Counter()
    rules = Counter()
    with open(path) as fh:
        for line in fh:
            for a in engine.process(json.loads(line)):
                sev[a["severity"]] += 1
                rules[a["rule"].split("_")[0]] += 1
    return sev, rules


def verdict(is_attack, security_hits):
    if is_attack:
        return "DETECTED" if security_hits else "MISSED"
    return "false positive" if security_hits else "clean"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("glob", nargs="?", default="data/processed/*.jsonl")
    ap.add_argument("--allowlist", default="config/allowlist.yaml")
    args = ap.parse_args()
    al = Allowlist(args.allowlist)

    rows = []
    for path in sorted(glob.glob(args.glob)):
        name = path.split("/")[-1].replace(".jsonl", "")
        is_attack = name.startswith(ATTACK_PREFIX)
        sev, rules = run(path, al)
        sec = sum(sev[s] for s in SECURITY)
        ops = sum(sev[s] for s in OPERATIONAL)
        rows.append((name, is_attack, sec, ops, sorted(rules), verdict(is_attack, sec)))

    print(f'{"flight":28} {"type":7} {"security":>8} {"ops":>4}  {"verdict":14} rules')
    print("-" * 92)
    for name, is_attack, sec, ops, rules, v in rows:
        kind = "ATTACK" if is_attack else "normal"
        print(f'{name:28} {kind:7} {sec:>8} {ops:>4}  {v:14} {",".join(rules) or "-"}')
    print("-" * 92)

    attacks = [r for r in rows if r[1]]
    normals = [r for r in rows if not r[1]]
    detected = sum(1 for r in attacks if r[2] > 0)
    fp = sum(1 for r in normals if r[2] > 0)
    print(f"attacks detected : {detected}/{len(attacks)}")
    print(f"false positives  : {fp}/{len(normals)} normal flights raised a security alert")
    print(f"operational events on normal flights: "
          f"{sum(r[3] for r in normals)} (sensor health, reconnect, in-flight audit)")


if __name__ == "__main__":
    main()
