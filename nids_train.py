"""
AI-NIDS: training and evaluation on NSL-KDD (binary: normal vs attack)

Usage:
    python nids_train.py                       # data files in the same folder as the script
    python nids_train.py --data-dir D:\\data --out-dir results --cv-folds 3

Needs: KDDTrain+.txt and KDDTest+.txt inside --data-dir
Outputs (in --out-dir): results.csv, comparison.png, confusion_matrix.png, nids_pipeline.pkl
"""
import argparse
import time
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

RANDOM_STATE = 42

COL_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
NUMERIC = [c for c in COL_NAMES if c not in CATEGORICAL + ["label", "difficulty"]]


def load_nsl_kdd(path):
    """Returns X (raw features, no encoding) and y (0 = normal, 1 = attack)."""
    df = pd.read_csv(path, header=None, names=COL_NAMES)
    y = (df["label"] != "normal").astype(int)
    X = df.drop(columns=["label", "difficulty"])  # 'difficulty' is not available in real traffic
    return X, y


def build_pipeline(model, scale):
    """Preprocessing + model in one object, so it can be saved and reused on raw data."""
    preprocess = ColumnTransformer(
        [
            # handle_unknown="ignore": an unseen category won't crash prediction
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
            ("num", StandardScaler() if scale else "passthrough", NUMERIC),
        ],
        sparse_threshold=0,  # always dense output
    )
    return Pipeline([("prep", preprocess), ("clf", model)])


def get_models():
    """name -> (estimator, needs_scaling). Trees don't need scaling; KNN/SVM/MLP do."""
    return {
        "Random Forest": (RandomForestClassifier(n_estimators=100, n_jobs=-1,
                                                 random_state=RANDOM_STATE), False),
        "Decision Tree": (DecisionTreeClassifier(random_state=RANDOM_STATE), False),
        "KNN": (KNeighborsClassifier(n_neighbors=5, n_jobs=-1), True),
        # LinearSVC is fast on 125k rows. For an RBF kernel use sklearn.svm.SVC
        # on a subsample (SVC is very slow on the full set).
        "SVM (Linear)": (LinearSVC(max_iter=5000, random_state=RANDOM_STATE), True),
        "Neural Net (MLP)": (MLPClassifier(hidden_layer_sizes=(128, 64), early_stopping=True,
                                           max_iter=200, random_state=RANDOM_STATE), True),
    }


def evaluate(pipe, X, y):
    """Metrics that matter for an IDS: recall (attacks caught), FPR (false alarms), speed."""
    t0 = time.perf_counter()
    pred = pipe.predict(X)
    elapsed = time.perf_counter() - t0
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    metrics = {
        "Accuracy": accuracy_score(y, pred),
        "Precision": precision_score(y, pred),
        "Recall": recall_score(y, pred),
        "F1": f1_score(y, pred),
        "FPR": fp / (fp + tn),
        "Detection time (us/sample)": elapsed / len(y) * 1e6,
    }
    return metrics, pred


def plot_comparison(results, path, show):
    cols = ["Accuracy", "Precision", "Recall", "F1"]
    names = list(results.index)
    x = np.arange(len(names))
    width = 0.2
    fig, ax = plt.subplots(figsize=(11, 5.5))
    for i, c in enumerate(cols):
        bars = ax.bar(x + (i - 1.5) * width, results[c] * 100, width, label=c)
        ax.bar_label(bars, fmt="%.1f", fontsize=7, padding=2)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15)
    ax.set_ylim(0, 105)  # full axis: differences are not visually exaggerated
    ax.set_ylabel("%")
    ax.set_title("Model comparison on KDDTest+")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.show() if show else plt.close(fig)


def plot_confusion(y_true, y_pred, title, path, show):
    cm = confusion_matrix(y_true, y_pred)
    disp = ConfusionMatrixDisplay(cm, display_labels=["Normal", "Attack"])
    disp.plot(cmap="Blues", values_format="d")
    plt.title(title)
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.show() if show else plt.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default=Path(__file__).parent, type=Path)
    ap.add_argument("--out-dir", default=Path("outputs"), type=Path)
    ap.add_argument("--cv-folds", default=3, type=int, help="folds for model selection (>=2)")
    ap.add_argument("--show", action="store_true", help="display plots as well as saving them")
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    X_train, y_train = load_nsl_kdd(args.data_dir / "KDDTrain+.txt")
    X_test, y_test = load_nsl_kdd(args.data_dir / "KDDTest+.txt")
    print(f"Train: {X_train.shape}  attacks={y_train.mean():.1%} | "
          f"Test: {X_test.shape}  attacks={y_test.mean():.1%}")

    cv = StratifiedKFold(args.cv_folds, shuffle=True, random_state=RANDOM_STATE)
    rows, fitted, test_preds = {}, {}, {}

    for name, (model, scale) in get_models().items():
        pipe = build_pipeline(model, scale)

        # 1) model selection uses cross-validation on TRAIN only (test set stays untouched)
        cv_f1 = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1", n_jobs=1).mean()

        # 2) final fit on the full train set, then a single evaluation on the test set
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        train_time = time.perf_counter() - t0
        metrics, pred = evaluate(pipe, X_test, y_test)

        rows[name] = {"CV F1 (train)": cv_f1, **metrics, "Train time (s)": train_time}
        fitted[name], test_preds[name] = pipe, pred
        print(f"[{name}] CV-F1={cv_f1:.4f} | test acc={metrics['Accuracy']:.4f} "
              f"recall={metrics['Recall']:.4f} FPR={metrics['FPR']:.4f}")

    results = pd.DataFrame(rows).T
    results.to_csv(args.out_dir / "results.csv", float_format="%.4f")
    print("\n", results.round(4).to_string())

    # Best model is picked by CV score, NOT by test score
    best = results["CV F1 (train)"].idxmax()
    print(f"\nBest model by cross-validation: {best}")
    print(classification_report(y_test, test_preds[best], target_names=["Normal", "Attack"]))

    plot_comparison(results, args.out_dir / "comparison.png", args.show)
    plot_confusion(y_test, test_preds[best], f"Confusion Matrix - {best}",
                   args.out_dir / "confusion_matrix.png", args.show)

    # Save the whole pipeline (encoding + scaling + model): it accepts RAW features
    model_path = args.out_dir / "nids_pipeline.pkl"
    joblib.dump(fitted[best], model_path)
    reloaded = joblib.load(model_path)
    sample = reloaded.predict(X_test.head(5))
    print(f"Saved {model_path} | sanity check on 5 raw test rows -> {sample.tolist()} "
          f"(true: {y_test.head(5).tolist()})")


if __name__ == "__main__":
    main()
