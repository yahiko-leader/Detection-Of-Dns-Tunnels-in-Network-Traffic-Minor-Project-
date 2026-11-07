#!/usr/bin/env python3
"""
Step 1: Prepare DNS features for deep learning.
- Remove fqdn column
- Encode rr_type categorical feature
- Standardize all numerical features
- Encode label target variable
- Output: features_ready.csv for ML training
"""

import csv
import numpy as np
import json
from sklearn.preprocessing import LabelEncoder, StandardScaler

INPUT_CSV = "data/raw/dns_features_with_tool.csv"
OUTPUT_CSV = "data/processed/features_ready.csv"

# Column indices in dns_features_with_tool.csv (0-based)
# 0: pcap_file        - ID column, drop for model
# 1: label            - TARGET variable
# 2: parent_domain    - HIGH CARDINALITY string (handled separately)
# 3: domain_shannon_entropy    - numerical
# 4: fqdn_length             - numerical
# 5: subdomain_length        - numerical
# 6: label_count             - numerical
# 7: consonant_ratio         - numerical
# 8: meaningful_substring_ratio - numerical
# 9: rr_type                 - CATEGORICAL, needs encoding
# 10-14: pkt_len_bin_*       - numerical (5 cols)
# 15: access_misscount       - numerical
# 16: access_hit_ratio       - numerical
# 17: cache_hit_ratio        - numerical
# 18: query_count            - numerical
# 19: response_count         - numerical
# 20-23: query_inter_arrival_* - numerical (4 cols)
# 24-27: response_latency_rtt_* - numerical (4 cols)
# 28: request_response_byte_ratio - numerical
# 29: unique_hostnames_per_domain - numerical
# 30: tunnel_tool            - for split
# 31: capture_file           - for split

NUMERICAL_COLS = list(range(3, 30))  # columns 3-29 are numerical
NUMERICAL_NAMES = [
    'domain_shannon_entropy', 'fqdn_length', 'subdomain_length',
    'label_count', 'consonant_ratio', 'meaningful_substring_ratio',
    'pkt_len_bin_0_100', 'pkt_len_bin_100_200', 'pkt_len_bin_200_400',
    'pkt_len_bin_400_800', 'pkt_len_bin_800_plus',
    'access_misscount', 'access_hit_ratio', 'cache_hit_ratio',
    'query_count', 'response_count',
    'query_inter_arrival_mean', 'query_inter_arrival_std',
    'query_inter_arrival_min', 'query_inter_arrival_max',
    'response_latency_rtt_mean', 'response_latency_rtt_std',
    'response_latency_rtt_min', 'response_latency_rtt_max',
    'request_response_byte_ratio', 'unique_hostnames_per_domain'
]


def main():
    print("=" * 60)
    print("STEP 1: PREPARE DNS FEATURES FOR DEEP LEARNING")
    print("=" * 60)

    # Read input CSV
    print(f"\nReading {INPUT_CSV}...")
    with open(INPUT_CSV, "r", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        rows = list(reader)

    print(f"Total rows: {len(rows)}")
    print(f"Columns: {len(header)}")

    # Extract components
    labels = [row[1] for row in rows]          # column 1: label (target)
    rr_types = [row[9] for row in rows]         # column 9: rr_type (categorical)
    tunnel_tools = [row[30] for row in rows]    # column 30: tunnel_tool (for split)
    capture_files = [row[31] for row in rows]   # column 31: capture_file (for split)

    # Extract numerical features (columns 3-29)
    X = np.zeros((len(rows), len(NUMERICAL_COLS)), dtype=np.float64)
    for i, row in enumerate(rows):
        for j, col_idx in enumerate(NUMERICAL_COLS):
            X[i, j] = float(row[col_idx])

    print(f"Numerical feature matrix shape: {X.shape}")
    print(f"Unique labels: {set(labels)}")
    print(f"Unique rr_type categories: {len(set(rr_types))}")
    print(f"Unique tunnel_tools: {len(set(tunnel_tools))}")
    print(f"Unique capture_files: {len(set(capture_files))}")

    # Encode rr_type
    print("\nEncoding rr_type categorical feature...")
    rr_le = LabelEncoder()
    rr_encoded = rr_le.fit_transform(rr_types)
    print(f"rr_type classes: {list(rr_le.classes_)}")
    print(f"Encoded range: {rr_encoded.min()} to {rr_encoded.max()}")

    # Encode target label
    print("\nEncoding target label...")
    label_le = LabelEncoder()
    y = label_le.fit_transform(labels)
    unique_labels, counts = np.unique(y, return_counts=True)
    label_dist = dict(zip(label_le.classes_, counts.tolist()))
    print(f"Label classes: {list(label_le.classes_)}")
    print(f"Label distribution:")
    for k, v in label_dist.items():
        print(f"  {k}: {v}")

    # Standardize numerical features
    print("\nStandardizing numerical features...")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    print(f"Feature mean after scaling (first 3): {X_scaled.mean(axis=0)[:3]}")
    print(f"Feature std after scaling (first 3): {X_scaled.std(axis=0)[:3]}")

    # Combine: scaled features + rr_type encoded
    X_combined = np.hstack([X_scaled, rr_encoded.reshape(-1, 1)])
    print(f"\nCombined feature matrix shape: {X_combined.shape}")

    # Write output CSV
    output_header = NUMERICAL_NAMES + ['rr_type', 'label']
    print(f"\nWriting {OUTPUT_CSV}...")
    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(output_header)
        for i in range(len(rows)):
            row = [str(X_combined[i, j]) for j in range(X_combined.shape[1])]
            row.append(str(y[i]))
            writer.writerow(row)

    print(f"Output rows: {len(rows)}, columns: {len(output_header)}")

    # Save encoder metadata for inference
    meta = {
        'label_classes': label_le.classes_.tolist(),
        'rr_type_classes': rr_le.classes_.tolist(),
        'feature_names': NUMERICAL_NAMES,
        'scaler_mean': scaler.mean_.tolist(),
        'scaler_scale': scaler.scale_.tolist()
    }
    with open('models/encoder_meta.json', 'w') as f:
        json.dump(meta, f, indent=2)
    print("Saved encoder metadata to models/encoder_meta.json")

    print("\n" + "=" * 60)
    print("STEP 1 COMPLETE: features_ready.csv created")
    print("=" * 60)


if __name__ == "__main__":
    main()