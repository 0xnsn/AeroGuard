"""Train an anomaly detector on normal traffic and flag anomalous windows.

Honest framing: this is a SECONDARY, illustrative layer. With only a handful
of flights it catches every attack window but also flags unusually busy but
legitimate periods (e.g. a GCS reconnect burst), so it is a low-priority
"analyst, please look" signal, never an auto-blocker. The clean structural
signal (an unexpected endpoint) is handled authoritatively by the rules
(R1/R2); a plain anomaly detector cannot flag a value just outside the range
it saw in training, which is exactly what that signal is.

We train only on NORMAL windows and hold out two normal flights to measure
false positives on traffic the model never saw.
"""
import argparse

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

FEATURES = ["n_msgs", "n_to_px4", "n_endpoints", "n_identities", "n_command_msgs"]
HOLDOUT_NORMAL = {"qgc_reconnect_01", "qgc_takeoff_land_01"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/ml/features.csv")
    ap.add_argument("--contamination", type=float, default=0.02)
    ap.add_argument("--holdout", nargs="*", default=None,
                    help="normal flight_ids to hold out for evaluation "
                         "(default: the two from the original experiment)")
    args = ap.parse_args()
    df = pd.read_csv(args.features)
    holdout = set(args.holdout) if args.holdout is not None else HOLDOUT_NORMAL

    is_normal = df["is_attack"] == 0
    train = df[is_normal & ~df["flight_id"].isin(holdout)]
    test = df[~is_normal | df["flight_id"].isin(holdout)].copy()
    if train.empty or test.empty:
        ap.error("empty train or evaluation set; check --holdout flight_ids "
                 f"(known normals: {sorted(df[is_normal]['flight_id'].unique())})")

    model = make_pipeline(
        StandardScaler(),
        IsolationForest(contamination=args.contamination, random_state=0),
    )
    model.fit(train[FEATURES])
    test["anomaly"] = (model.predict(test[FEATURES]) == -1).astype(int)

    print(f"trained on {len(train)} normal windows "
          f"from {train['flight_id'].nunique()} flights\n")

    summary = test.groupby("flight_id").agg(
        attack=("is_attack", "max"),
        windows=("anomaly", "size"),
        flagged=("anomaly", "sum"),
    ).sort_values("attack")
    summary["verdict"] = summary.apply(
        lambda r: ("DETECTED" if r["flagged"] else "MISSED") if r["attack"]
        else ("false positive" if r["flagged"] else "clean"), axis=1)
    print(summary.to_string())

    attacks = summary[summary["attack"] == 1]
    normals = summary[summary["attack"] == 0]
    print(f"\nattacks with >=1 flagged window : {int((attacks['flagged'] > 0).sum())}/{len(attacks)}")
    print(f"held-out normal flights flagged : {int((normals['flagged'] > 0).sum())}/{len(normals)}")
    print("note: ML is a secondary signal; the rules stay authoritative.")


if __name__ == "__main__":
    main()
