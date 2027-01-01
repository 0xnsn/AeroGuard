"""Supervised behavioural attack detection, evaluated without leakage.

Question: can a model separate a real attack from merely-busy-but-legitimate
traffic (e.g. a GCS reconnect parameter flood) using BEHAVIOUR alone, without
the structural "new endpoint" marker the rules already use? If so, the model
would also catch an insider that reuses a legitimate endpoint.

We evaluate with leave-one-flight-out cross-validation: a whole flight is held
out on each fold, so the model is always tested on traffic it never saw. The
default 0.5 threshold is arbitrary, so we also pick the F1-optimal operating
point from the precision/recall curve (an honest caveat: with more data this
threshold would be chosen on a separate validation fold, not the test scores).
"""
import argparse

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (confusion_matrix, precision_recall_curve,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.model_selection import LeaveOneGroupOut, cross_val_predict

BEHAVIORAL = ["n_msgs", "n_to_px4", "n_command_msgs", "n_cmdlong", "n_setmode",
              "n_mission", "n_param", "n_hb", "n_msg_types", "frac_to_px4"]
STRUCTURAL = ["n_endpoints", "n_identities"]


def cv_proba(X, y, groups):
    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                 random_state=0)
    return cross_val_predict(clf, X, y, groups=groups, cv=LeaveOneGroupOut(),
                             method="predict_proba")[:, 1]


def report(name, y, proba, thr=0.5):
    pred = (proba >= thr).astype(int)
    p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary",
                                                 zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    print(f"\n=== {name} (threshold {thr:.2f}) ===")
    print(f"precision {p:.2f}  recall {r:.2f}  f1 {f:.2f}  "
          f"roc_auc {roc_auc_score(y, proba):.3f}")
    print(f"confusion: TP {tp}  FP {fp}  FN {fn}  TN {tn}")


def best_f1_threshold(y, proba):
    prec, rec, thr = precision_recall_curve(y, proba)
    f1 = 2 * prec[:-1] * rec[:-1] / (prec[:-1] + rec[:-1] + 1e-9)
    i = int(np.argmax(f1))
    return thr[i]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="data/ml/features.csv")
    args = ap.parse_args()
    df = pd.read_csv(args.features)
    y = df["malicious"].values
    groups = df["flight_id"].values

    pb = cv_proba(df[BEHAVIORAL], y, groups)
    report("behaviour only", y, pb, 0.5)
    thr = best_f1_threshold(y, pb)
    report("behaviour only, tuned", y, pb, thr)

    pbs = cv_proba(df[BEHAVIORAL + STRUCTURAL], y, groups)
    report("behaviour + structure", y, pbs, 0.5)

    clf = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                 random_state=0)
    clf.fit(df[BEHAVIORAL + STRUCTURAL], y)
    imp = pd.Series(clf.feature_importances_,
                    index=BEHAVIORAL + STRUCTURAL).sort_values(ascending=False)
    print("\nfeature importance (full fit):")
    print(imp.round(3).to_string())


if __name__ == "__main__":
    main()
