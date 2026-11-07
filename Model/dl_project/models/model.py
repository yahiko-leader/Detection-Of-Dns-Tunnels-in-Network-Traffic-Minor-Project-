"""
DNS Tunneling Detection - final model script
=============================================

What this file does (in simple words)
-------------------------------------
1. TRAIN   : reads your features CSV, trains a Random Forest model, tests it on
             tunnel tools it has NEVER seen, and saves the model to disk.
2. PREDICT : loads the saved model and tells you, for new DNS rows, whether
             each one is normal or a tunnel.

How to use it
-------------
    # Train (uses data/raw/dns_features_with_tool.csv by default)
    python model.py train

    # Train on your own CSV path
    python model.py train --data "D:/path/to/dns_features_with_tool.csv"

    # Quick test run on a small part of the data (a few minutes instead of a long time)
    python model.py train --sample 200000

    # Predict for a new CSV that has the same feature columns
    python model.py predict --input new_dns_rows.csv --output predictions.csv

After training, pictures and tables are saved in the  reports/  folder
(confusion matrix, feature importance, scores per class, class counts).
If matplotlib is unavailable, CSV reports are still saved and PNG charts are
skipped. Install matplotlib with  python -m pip install matplotlib  for charts.

Use it from another file (for example the Streamlit app):
    from model import load_model, predict, predict_one
    bundle = load_model()
    result = predict_one(bundle, {"domain_shannon_entropy": 4.7, ...})

Why Random Forest?
------------------
In your notebook it gave the best score on unseen tools (about 80 %) compared with
Logistic Regression (about 54 %) and MLP (about 24 %). It also does not need
feature scaling, so there is no scaler to save and keep in sync.
"""

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
try:
    import matplotlib
    matplotlib.use("Agg")  # draw pictures straight to files (no window needed)
    import matplotlib.pyplot as plt
except ModuleNotFoundError as exc:
    if exc.name != "matplotlib":
        raise
    plt = None
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# --------------------------------------------------------------------------- #
# Settings (change these if needed)
# --------------------------------------------------------------------------- #
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATA = BASE_DIR.parent / "data" / "raw" / "dns_features_with_tool.csv"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "dns_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"
IMPORTANCE_PATH = MODEL_DIR / "feature_importance.csv"
REPORT_DIR = BASE_DIR / "reports"          # all figures and tables go here

LABEL_COLUMN = "label"            # normal / tunnel / unknownTunnel / crossEndPoint / wildcard
TOOL_COLUMN = "tunnel_tool"       # which tunneling tool created the traffic
NORMAL_LABEL = "normal"

# The columns the model learns from (same as your notebook).
FEATURE_COLUMNS = [
    "domain_shannon_entropy", "fqdn_length", "subdomain_length", "label_count",
    "consonant_ratio", "meaningful_substring_ratio",
    "pkt_len_bin_0_100", "pkt_len_bin_100_200", "pkt_len_bin_200_400",
    "pkt_len_bin_400_800", "pkt_len_bin_800_plus",
    "access_misscount", "access_hit_ratio", "cache_hit_ratio",
    "query_count", "response_count",
    "query_inter_arrival_mean", "query_inter_arrival_std",
    "query_inter_arrival_min", "query_inter_arrival_max",
    "response_latency_rtt_mean", "response_latency_rtt_std",
    "response_latency_rtt_min", "response_latency_rtt_max",
    "request_response_byte_ratio", "unique_hostnames_per_domain",
    "rr_type",
]

# Split by TOOL (not randomly) so the test shows how the model handles tools it never saw.
TRAIN_TOOLS = [
    "normal", "dnscat2-cname", "dnscat2-txt", "dnscat2-mx",
    "iodine-a", "iodine-mx", "iodine-cname", "iodine-srv",
    "AndIodine-CNAME", "AndIodine-TXT", "AndIodine-MX", "AndIodine-SRV",
    "dns2tcp-key", "dns2tcp-txt",
    "tcp-over-dns-CNAME", "tcp-over-dns-TXT",
    "wildcard",
]
TEST_TOOLS = [
    "cobalstrike", "ozymandns", "DNS-shell", "dnspot",
    "iodine-private", "iodine-txt", "iodine-NULL",
]

# Random Forest settings (same as the notebook)
N_TREES = 100
RANDOM_STATE = 42


# --------------------------------------------------------------------------- #
# Data loading and cleaning
# --------------------------------------------------------------------------- #
def clean_features(df, drop_bad_rows):
    """Remove 'infinity' values. For training we drop broken rows; for
    prediction we keep every row and fill the broken cells with 0."""
    df = df.copy()
    df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan)
    if drop_bad_rows:
        before = len(df)
        df = df.dropna(subset=FEATURE_COLUMNS).reset_index(drop=True)
        print(f"  Dropped {before - len(df):,} rows with missing/infinite values")
    else:
        df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].fillna(0)
    return df


def load_training_data(csv_path):
    csv_path = Path(csv_path)
    if not csv_path.exists():
        sys.exit(f"ERROR: data file not found: {csv_path}\n"
                 f"Use  --data <path to dns_features_with_tool.csv>")

    print(f"Loading {csv_path} ...")
    header = pd.read_csv(csv_path, nrows=0).columns
    needed = FEATURE_COLUMNS + [LABEL_COLUMN, TOOL_COLUMN]
    missing = [c for c in needed if c not in header]
    if missing:
        sys.exit(f"ERROR: these columns are missing from the CSV: {missing}")

    dtypes = {c: "float32" for c in FEATURE_COLUMNS}
    df = pd.read_csv(csv_path, usecols=needed, dtype=dtypes)
    print(f"  Loaded {len(df):,} rows")
    return clean_features(df, drop_bad_rows=True)


def split_by_tool(df):
    """Train on one group of tools, test on a different group of tools."""
    overlap = set(TRAIN_TOOLS) & set(TEST_TOOLS)
    assert not overlap, f"Tool is in both train and test lists: {overlap}"

    train_df = df[df[TOOL_COLUMN].isin(TRAIN_TOOLS)].reset_index(drop=True)
    test_df = df[df[TOOL_COLUMN].isin(TEST_TOOLS)].reset_index(drop=True)

    unused = sorted(set(df[TOOL_COLUMN].unique()) - set(TRAIN_TOOLS) - set(TEST_TOOLS))
    print(f"  Train rows: {len(train_df):,}   Test rows: {len(test_df):,}")
    print(f"  Tools in test data: {sorted(test_df[TOOL_COLUMN].unique())}")
    if unused:
        print(f"  Tools not used in either split: {unused}")
    if len(test_df) == 0:
        sys.exit("ERROR: no test rows found - check TEST_TOOLS names.")
    return train_df, test_df


# --------------------------------------------------------------------------- #
# Training and evaluation
# --------------------------------------------------------------------------- #
def train_model(train_df, n_trees=N_TREES):
    print(f"\nTraining Random Forest ({n_trees} trees) on {len(train_df):,} rows ...")
    start = time.time()
    model = RandomForestClassifier(
        n_estimators=n_trees, random_state=RANDOM_STATE, n_jobs=-1
    )
    model.fit(train_df[FEATURE_COLUMNS], train_df[LABEL_COLUMN])
    print(f"  Done in {time.time() - start:.0f} seconds")
    return model


def evaluate_model(model, test_df):
    X_test = test_df[FEATURE_COLUMNS]
    y_true = test_df[LABEL_COLUMN].values
    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_true, y_pred)
    classes = sorted(set(model.classes_) | set(y_true))
    cm = confusion_matrix(y_true, y_pred, labels=classes)

    # "Is it a tunnel at all?" view: anything that is not 'normal' counts as a tunnel.
    true_tunnel = y_true != NORMAL_LABEL
    pred_tunnel = y_pred != NORMAL_LABEL
    detection_rate = float(pred_tunnel[true_tunnel].mean()) if true_tunnel.any() else None
    false_alarm_rate = float(pred_tunnel[~true_tunnel].mean()) if (~true_tunnel).any() else None

    print("\n" + "=" * 60)
    print("RESULTS ON UNSEEN TUNNEL TOOLS")
    print("=" * 60)
    print(f"Exact-class accuracy : {accuracy:.4f}  ({accuracy * 100:.2f} %)")
    if detection_rate is not None:
        print(f"Tunnel detection rate: {detection_rate:.4f}  "
              f"(tunnel rows flagged as 'not normal')")
    if false_alarm_rate is not None:
        print(f"False alarm rate     : {false_alarm_rate:.4f}  "
              f"(normal rows wrongly flagged)")
    else:
        print("False alarm rate     : n/a (the test set has no normal rows)")
    print("\nPer-class report:")
    print(classification_report(y_true, y_pred, zero_division=0))
    print("Confusion matrix (rows = real, columns = predicted)")
    print(f"Order: {classes}")
    print(cm)

    report = classification_report(y_true, y_pred, zero_division=0, output_dict=True)
    return {
        "accuracy": float(accuracy),
        "tunnel_detection_rate": detection_rate,
        "false_alarm_rate": false_alarm_rate,
        "classes": classes,
        "confusion_matrix": cm.tolist(),
        "report": report,
        "n_test_rows": int(len(test_df)),
    }, y_true, y_pred



# --------------------------------------------------------------------------- #
# Figures and tables
# --------------------------------------------------------------------------- #
def _plot_confusion(cm, row_labels, col_labels, title, path, as_percent):
    """Draw a confusion matrix as a coloured grid with numbers inside."""
    data = cm.astype(float)
    if as_percent:
        totals = data.sum(axis=1, keepdims=True)
        data = np.divide(data, totals, out=np.zeros_like(data), where=totals > 0) * 100

    fig, ax = plt.subplots(figsize=(1.3 * len(col_labels) + 3, 1.0 * len(row_labels) + 3))
    im = ax.imshow(data, cmap="Blues", vmin=0, vmax=100 if as_percent else None)
    ax.set_xticks(range(len(col_labels)))
    ax.set_xticklabels(col_labels, rotation=30, ha="right")
    ax.set_yticks(range(len(row_labels)))
    ax.set_yticklabels(row_labels)
    ax.set_xlabel("Predicted by model")
    ax.set_ylabel("Real label")
    ax.set_title(title)
    cutoff = data.max() / 2 if data.max() > 0 else 0
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            text = f"{data[i, j]:.1f}%" if as_percent else f"{int(data[i, j]):,}"
            ax.text(j, i, text, ha="center", va="center",
                    color="white" if data[i, j] > cutoff else "black", fontsize=9)
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def make_reports(model, metrics, train_df, test_df, y_true, y_pred):
    """Save pictures (PNG) and tables (CSV) that you can put in your project report."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    classes = metrics["classes"]
    cm = np.array(metrics["confusion_matrix"])

    # Only show real-label rows that actually exist in the test set
    present = [i for i, c in enumerate(classes) if cm[i].sum() > 0]
    rows = [classes[i] for i in present]
    cm_shown = cm[present]

    # --- Tables (CSV) ---
    pd.DataFrame(cm, index=classes, columns=classes).to_csv(REPORT_DIR / "confusion_matrix.csv")
    report_df = pd.DataFrame(metrics["report"]).T
    report_df.to_csv(REPORT_DIR / "classification_report.csv")
    summary = pd.DataFrame([{
        "train_rows": len(train_df), "test_rows": len(test_df),
        "accuracy": metrics["accuracy"],
        "tunnel_detection_rate": metrics["tunnel_detection_rate"],
        "false_alarm_rate": metrics["false_alarm_rate"],
    }])
    summary.to_csv(REPORT_DIR / "results_summary.csv", index=False)

    if plt is None:
        print("\nmatplotlib is not installed; saved CSV reports but skipped PNG charts.")
        print("Install it with: python -m pip install matplotlib")
        return

    # --- Figure 1 and 2: confusion matrix (counts and percent) ---
    _plot_confusion(cm_shown, rows, classes, "Confusion matrix (number of rows)",
                    REPORT_DIR / "confusion_matrix_counts.png", as_percent=False)
    _plot_confusion(cm_shown, rows, classes,
                    "Confusion matrix (% of each real class)",
                    REPORT_DIR / "confusion_matrix_percent.png", as_percent=True)

    # --- Figure 3: feature importance ---
    imp = (pd.DataFrame({"feature": FEATURE_COLUMNS, "importance": model.feature_importances_})
           .sort_values("importance"))
    fig, ax = plt.subplots(figsize=(8, 8))
    ax.barh(imp["feature"], imp["importance"], color="#2b6cb0")
    ax.set_xlabel("Importance (higher = model relies on it more)")
    ax.set_title("Feature importance (Random Forest)")
    fig.tight_layout()
    fig.savefig(REPORT_DIR / "feature_importance.png", dpi=150)
    plt.close(fig)

    # --- Figure 4: precision / recall / f1 for each class in the test set ---
    cls_rows = report_df.loc[[c for c in rows if c in report_df.index],
                             ["precision", "recall", "f1-score"]]
    ax = cls_rows.plot(kind="bar", figsize=(8, 5), ylim=(0, 1.05), rot=0,
                       color=["#2b6cb0", "#38a169", "#dd6b20"])
    ax.set_title("Precision, recall and F1 on unseen tools")
    ax.set_ylabel("Score (0 to 1)")
    ax.figure.tight_layout()
    ax.figure.savefig(REPORT_DIR / "per_class_scores.png", dpi=150)
    plt.close(ax.figure)

    # --- Figure 5: how many rows of each label in train vs test ---
    counts = pd.DataFrame({
        "train": train_df[LABEL_COLUMN].value_counts(),
        "test": test_df[LABEL_COLUMN].value_counts(),
    }).fillna(0)
    ax = counts.plot(kind="bar", figsize=(8, 5), rot=20, color=["#2b6cb0", "#dd6b20"])
    ax.set_yscale("log")
    ax.set_title("Rows per label in train and test (log scale)")
    ax.set_ylabel("Number of rows")
    ax.figure.tight_layout()
    ax.figure.savefig(REPORT_DIR / "class_distribution.png", dpi=150)
    plt.close(ax.figure)

    print(f"\nSaved figures and tables in: {REPORT_DIR}")
    for f in sorted(REPORT_DIR.iterdir()):
        print(f"  - {f.name}")


def save_model(model, metrics, n_train_rows):
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    bundle = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "classes": list(model.classes_),
        "normal_label": NORMAL_LABEL,
        "train_tools": TRAIN_TOOLS,
        "test_tools": TEST_TOOLS,
    }
    joblib.dump(bundle, MODEL_PATH, compress=3)

    importance = (
        pd.DataFrame({"feature": FEATURE_COLUMNS, "importance": model.feature_importances_})
        .sort_values("importance", ascending=False)
        .reset_index(drop=True)
    )
    importance.to_csv(IMPORTANCE_PATH, index=False)

    metrics = dict(metrics, n_train_rows=int(n_train_rows),
                   trained_at=time.strftime("%Y-%m-%d %H:%M:%S"))
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print(f"\nSaved model      : {MODEL_PATH}")
    print(f"Saved metrics    : {METRICS_PATH}")
    print(f"Saved importance : {IMPORTANCE_PATH}")
    print("\nTop 5 most useful features:")
    print(importance.head(5).to_string(index=False))


def run_training(data_path, n_trees, sample):
    df = load_training_data(data_path)
    train_df, test_df = split_by_tool(df)

    if sample and sample < len(train_df):
        print(f"  Quick mode: using a random {sample:,} rows of training data")
        train_df = train_df.sample(n=sample, random_state=RANDOM_STATE).reset_index(drop=True)

    model = train_model(train_df, n_trees)
    metrics, y_true, y_pred = evaluate_model(model, test_df)
    save_model(model, metrics, len(train_df))
    make_reports(model, metrics, train_df, test_df, y_true, y_pred)


# --------------------------------------------------------------------------- #
# Using the saved model (for the next steps / Streamlit app)
# --------------------------------------------------------------------------- #
def load_model(path=MODEL_PATH):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"No saved model at {path}. Run:  python model.py train")
    return joblib.load(path)


def predict(bundle, df):
    """df must contain all FEATURE_COLUMNS. Returns one result row per input row."""
    missing = [c for c in bundle["feature_columns"] if c not in df.columns]
    if missing:
        raise ValueError(f"Input is missing these columns: {missing}")

    data = clean_features(df[bundle["feature_columns"]].astype("float32"), drop_bad_rows=False)
    model = bundle["model"]
    probs = model.predict_proba(data)
    best = probs.argmax(axis=1)

    out = pd.DataFrame(index=df.index)
    out["prediction"] = np.array(model.classes_)[best]
    out["confidence"] = probs[np.arange(len(probs)), best].round(4)
    out["is_tunnel"] = out["prediction"] != bundle["normal_label"]
    return out


def predict_one(bundle, features):
    """features: a dict like {"domain_shannon_entropy": 4.7, ..., "rr_type": 16}"""
    return predict(bundle, pd.DataFrame([features])).iloc[0].to_dict()


def run_prediction(input_path, output_path):
    bundle = load_model()
    df = pd.read_csv(input_path)
    result = predict(bundle, df)
    combined = pd.concat([df, result], axis=1)
    if output_path:
        combined.to_csv(output_path, index=False)
        print(f"Saved predictions to {output_path}")
    print(result["prediction"].value_counts().to_string())
    print(f"\nFlagged as tunnel: {int(result['is_tunnel'].sum()):,} of {len(result):,} rows")


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #
def main():
    parser = argparse.ArgumentParser(description="DNS tunneling detection model")
    parser.add_argument("command", nargs="?", default="train", choices=["train", "predict"])
    parser.add_argument("--data", default=str(DEFAULT_DATA), help="training CSV (train)")
    parser.add_argument("--trees", type=int, default=N_TREES, help="number of trees (train)")
    parser.add_argument("--sample", type=int, default=0,
                        help="use only this many training rows, for a quick test (train)")
    parser.add_argument("--input", help="CSV to predict on (predict)")
    parser.add_argument("--output", help="where to save predictions (predict)")
    args = parser.parse_args()

    if args.command == "train":
        run_training(args.data, args.trees, args.sample)
    else:
        if not args.input:
            sys.exit("ERROR: predict needs  --input <file.csv>")
        run_prediction(args.input, args.output)


if __name__ == "__main__":
    main()