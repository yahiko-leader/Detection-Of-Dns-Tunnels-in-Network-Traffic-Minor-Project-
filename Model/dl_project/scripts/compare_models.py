#!/usr/bin/env python3
"""
Step 3 (Alternative): MLP vs Random Forest vs Logistic Regression
with feature ablation study.

Compares classical ML approaches and removes features one at a time
to see which features matter most.
"""

import csv
import numpy as np
import json
import os

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.neural_network import MLPClassifier
    from sklearn.metrics import accuracy_score, classification_report
    from sklearn.preprocessing import LabelEncoder
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    print("WARNING: scikit-learn not installed.")


INPUT_CSV = "data/processed/features_ready.csv"


def load_data(csv_path):
    """Load processed features and labels."""
    X = []
    y = []
    feature_names = []

    with open(csv_path, "r", newline="") as f:
        reader = csv.reader(f)
        feature_names = next(reader)
        for row in reader:
            X.append([float(v) for v in row[:-1]])  # all but last column
            y.append(int(row[-1]))                   # last column is label

    return np.array(X), np.array(y), feature_names


def train_and_evaluate(name, model, X_train, y_train, X_test, y_test):
    """Train model and return accuracy."""
    model.fit(X_train, y_train)
    train_pred = model.predict(X_train)
    test_pred = model.predict(X_test)
    train_acc = accuracy_score(y_train, train_pred)
    test_acc = accuracy_score(y_test, test_pred)
    print(f"  {name:25s} Train Acc: {train_acc:.4f}  Test Acc: {test_acc:.4f}")
    return train_acc, test_acc


def ablation_study(name, model_class, model_params, X_train, y_train,
                   X_test, y_test, feature_names):
    """Remove features one at a time to see which matter."""
    print(f"\n--- Ablation Study: {name} ---")
    print(f"{'Feature Removed':40s} {'Test Acc':>10s} {'Drop':>8s}")
    print("-" * 60)

    # Baseline (all features)
    base_model = model_class(**model_params)
    base_model.fit(X_train, y_train)
    base_pred = base_model.predict(X_test)
    base_acc = accuracy_score(y_test, base_pred)
    print(f"{'All features (baseline)':40s} {base_acc:>10.4f} {'--':>8s}")

    # Remove one feature at a time
    results = []
    for i, feat_name in enumerate(feature_names):
        # Remove feature i
        X_train_ablated = np.delete(X_train, i, axis=1)
        X_test_ablated = np.delete(X_test, i, axis=1)

        model = model_class(**model_params)
        model.fit(X_train_ablated, y_train)
        pred = model.predict(X_test_ablated)
        acc = accuracy_score(y_test, pred)
        drop = base_acc - acc
        results.append((feat_name, acc, drop))
        print(f"{feat_name:40s} {acc:>10.4f} {drop:>+8.4f}")

    # Sort by impact (biggest drop first)
    results.sort(key=lambda x: -x[2])
    print(f"\nMost important features (by accuracy drop when removed):")
    for feat_name, acc, drop in results[:5]:
        print(f"  {feat_name}: dropping reduces accuracy by {drop:.4f}")

    return results


def main():
    if not HAS_SKLEARN:
        print("scikit-learn not available. Cannot run comparison.")
        return

    print("=" * 60)
    print("STEP 3: MLP vs Random Forest vs Logistic Regression")
    print("With Feature Ablation Study")
    print("=" * 60)

    # Load data
    print(f"\nLoading {INPUT_CSV}...")
    X, y, feature_names = load_data(INPUT_CSV)
    print(f"Shape: X={X.shape}, y={y.shape}")
    print(f"Features: {len(feature_names)} (last is rr_type, second-to-last is label)")
    # Actually feature_names includes 'label' at end
    feature_names = feature_names[:-1]  # remove 'label' from feature names
    print(f"Actual feature count: {len(feature_names)}")

    # Label distribution
    unique, counts = np.unique(y, return_counts=True)
    print(f"Label distribution: {dict(zip(unique.tolist(), counts.tolist()))}")

    # Train/test split
    from sklearn.model_selection import train_test_split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"\nTrain: {X_train.shape}, Test: {X_test.shape}")

    # Define models
    models_to_compare = {
        "Logistic Regression": (LogisticRegression, {'max_iter': 1000, 'random_state': 42}),
        "Random Forest": (RandomForestClassifier, {'n_estimators': 100, 'random_state': 42, 'n_jobs': -1}),
        "MLP (Neural Net)": (MLPClassifier, {'hidden_layer_sizes': (128, 64), 'max_iter': 200, 'random_state': 42}),
    }

    # Train and compare all models
    print("\n" + "=" * 60)
    print("MODEL COMPARISON")
    print("=" * 60)
    results = {}
    for name, (model_class, params) in models_to_compare.items():
        print(f"\nTraining {name}...")
        train_acc, test_acc = train_and_evaluate(
            name, model_class(**params), X_train, y_train, X_test, y_test
        )
        results[name] = {'train_acc': train_acc, 'test_acc': test_acc}

    # Summary
    print("\n" + "=" * 60)
    print("SUMMARY - Test Accuracy Comparison")
    print("=" * 60)
    for name, res in sorted(results.items(), key=lambda x: -x[1]['test_acc']):
        print(f"  {name:25s}: {res['test_acc']:.4f}")

    # Ablation study on best model
    best_name = max(results, key=lambda k: results[k]['test_acc'])
    best_model_class, best_params = models_to_compare[best_name]
    print(f"\nBest model: {best_name}")

    ablation_study(
        best_name, best_model_class, best_params,
        X_train, y_train, X_test, y_test, feature_names
    )

    print("\n" + "=" * 60)
    print("INTERPRETATION")
    print("=" * 60)
    print("""
If MLP significantly outperforms RF and LR:
  → Deep learning captures non-linear feature interactions
  → Justifies using neural networks for this task

If RF/MLP are close:
  → Features are already informative enough
  → Simpler models may suffice

Ablation study shows which features matter most:
  → Remove low-impact features for simpler model
  → Focus feature engineering on high-impact ones
""")

    # Save results
    os.makedirs("results", exist_ok=True)
    with open("results/model_comparison.json", "w") as f:
        json.dump(results, f, indent=2)
    print("Results saved to results/model_comparison.json")


if __name__ == "__main__":
    main()