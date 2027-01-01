"""Per-window features for behavioural attack detection.

Goal: detect an attack from HOW the traffic behaves, not just from the
obvious structural marker (a new endpoint) that the rules already catch.
Each 1 s window is described with behavioural features (message mix, command
and parameter volume, direction); the structural features (endpoint/identity
counts) are kept separately so we can later compare "behaviour only" vs
"with structure".

The ground-truth window label comes from the rule engine's allowlist: a
window is malicious if it carries a to-PX4 message from a source the
allowlist would reject (unknown identity, wrong endpoint, or role violation).
"""
import argparse
import os

import pandas as pd

from src.detection.allowlist import Allowlist

WINDOW_S = 1.0
CMD_TYPES = {"COMMAND_LONG", "COMMAND_INT", "SET_MODE",
             "MISSION_COUNT", "MISSION_ITEM_INT", "MISSION_CLEAR_ALL"}
PARAM_TYPES = {"PARAM_VALUE", "PARAM_REQUEST_LIST", "PARAM_REQUEST_READ", "PARAM_SET"}
MISSION_TYPES = {"MISSION_COUNT", "MISSION_ITEM_INT", "MISSION_CLEAR_ALL"}


def label_malicious(df, al):
    """1 for each to-PX4 message the allowlist would reject, else 0."""
    mal = pd.Series(0, index=df.index)
    for i, r in df[df["direction"] == "to_px4"].iterrows():
        status, entry = al.match(r["sysid"], r["compid"], r["src_ip"], r["src_port"])
        if status != "ok" or not al.is_allowed(entry, r["msg_type"]):
            mal.at[i] = 1
    return mal


def build(df, al):
    df = df.copy()
    df["endpoint"] = df["src_ip"].astype(str) + ":" + df["src_port"].astype(str)
    df["identity"] = df["sysid"].astype(str) + "/" + df["compid"].astype(str)
    df["to_px4"] = (df["direction"] == "to_px4").astype(int)
    df["is_cmd"] = df["msg_type"].isin(CMD_TYPES).astype(int)
    df["is_cmdlong"] = df["msg_type"].isin({"COMMAND_LONG", "COMMAND_INT"}).astype(int)
    df["is_setmode"] = (df["msg_type"] == "SET_MODE").astype(int)
    df["is_mission"] = df["msg_type"].isin(MISSION_TYPES).astype(int)
    df["is_param"] = df["msg_type"].isin(PARAM_TYPES).astype(int)
    df["is_hb"] = (df["msg_type"] == "HEARTBEAT").astype(int)
    df["malicious"] = label_malicious(df, al)
    df["window"] = df.groupby("flight_id")["ts"].transform(
        lambda s: ((s - s.min()) // WINDOW_S).astype(int))

    g = df.groupby(["flight_id", "window"])
    feats = g.agg(
        n_msgs=("ts", "size"),
        n_to_px4=("to_px4", "sum"),
        n_command_msgs=("is_cmd", "sum"),
        n_cmdlong=("is_cmdlong", "sum"),
        n_setmode=("is_setmode", "sum"),
        n_mission=("is_mission", "sum"),
        n_param=("is_param", "sum"),
        n_hb=("is_hb", "sum"),
        n_msg_types=("msg_type", "nunique"),
        n_endpoints=("endpoint", "nunique"),
        n_identities=("identity", "nunique"),
        malicious=("malicious", "max"),
    ).reset_index()
    feats["frac_to_px4"] = (feats["n_to_px4"] / feats["n_msgs"]).round(3)
    feats["is_attack"] = feats["flight_id"].str.startswith("attack_").astype(int)
    return feats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--messages", default="data/processed/messages.csv")
    ap.add_argument("--allowlist", default="config/allowlist.yaml")
    ap.add_argument("--out", default="data/ml/features.csv")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    df = pd.read_csv(args.messages)
    al = Allowlist(args.allowlist)
    feats = build(df, al)
    feats.to_csv(args.out, index=False)
    print(f"windows: {len(feats)}  malicious windows: {int(feats['malicious'].sum())}  ->  {args.out}")
    print(feats.groupby("malicious")[["n_param", "n_cmdlong", "n_setmode", "n_mission", "n_endpoints"]].mean().round(2))


if __name__ == "__main__":
    main()
