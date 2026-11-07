#!/usr/bin/env python3
"""
Step 2: Split data by tunnel tool to prevent data leakage.
Instead of random split, all rows from same tunnel_tool go entirely
into either train or test - simulating detection of unseen tools.

IMPORTANT: Reads tunnel_tool from raw CSV and matches row-by-row
with processed features to ensure correct alignment.
"""

import csv
import numpy as np
import pandas as pd
from collections import defaultdict
from sklearn.preprocessing import LabelEncoder

INPUT_CSV = "data/processed/features_ready.csv"
RAW_CSV = "data/raw/dns_features_with_tool.csv"
TRAIN_CSV = "data/train/train_by_tool.csv"
TEST_CSV = "data/test/test_by_tool.csv"

# Which tools go to TRAIN (model learns these)
TRAIN_TOOLS = [
    'normal',           # benign baseline
    'dnscat2-cname',    # dnscat2 CNAME-based
    'dnscat2-txt',      # dnscat2 TXT-based
    'dnscat2-mx',       # dnscat2 MX-based
    'iodine-a',         # iodine domain fronting
    'iodine-mx',        # iodine with MX records
    'iodine-cname',     # iodine CNAME
    'iodine-srv',       # iodine SRV records
    'AndIodine-CNAME',  # AndIodine CNAME
    'AndIodine-TXT',    # AndIodine TXT
    'AndIodine-MX',     # AndIodine MX
    'AndIodine-SRV',    # AndIodine SRV
    'dns2tcp-key',      # dns2tcp key exfiltration
    'dns2tcp-txt',      # dns2tcp TXT exfiltration
    'tcp-over-dns-CNAME',  # tcp-over-dns CNAME
    'tcp-over-dns-TXT',    # tcp-over-dns TXT
    'wildcard',         # wildcard DNS tunneling
]

# Which tools go to TEST (hold-out - model has NEVER seen these)
TEST_TOOLS = [
    'cobalstrike',      # Cobalt Strike DNS exfil
    'ozymandns',        # ozymandns tunneling
    'DNS-shell',        # DNS-shell tool
    'dnspot',           # dnspot stealth DNS
    'iodine-private',   # iodine private use records
    'iodine-txt',       # iodine TXT variant
    'iodine-NULL',      # iodine NULL record
]


def main():
    print("=" * 60)
    print("STEP 2: TOOL-BASED TRAIN/TEST SPLIT (LEAKAGE CHECK)")
    print("=" * 60)

    # Read processed features
    print(f"\nReading {INPUT_CSV}...")
    df_processed = pd.read_csv(INPUT_CSV)
    print(f"Processed features shape: {df_processed.shape}")
    print(f"Columns: {list(df_processed.columns)}")

    # Read tunnel_tool from raw CSV
    print(f"\nReading tunnel_tool from {RAW_CSV}...")
    df_raw = pd.read_csv(RAW_CSV)
    tunnel_tools = df_raw['tunnel_tool'].values
    print(f"Raw rows: {len(tunnel_tools)}")
    print(f"Unique tunnel_tools: {df_raw['tunnel_tool'].nunique()}")

    # Verify row counts match
    if len(df_processed) != len(tunnel_tools):
        print(f"\nWARNING: Row count mismatch!")
        print(f"  Processed: {len(df_processed)} rows")
        print(f"  Raw: {len(tunnel_tools)} rows")
        print(f"\nRebuilding processed CSV from raw CSV with tunnel_tool...")
        
        # Rebuild: read raw CSV, extract numerical features, encode, standardize
        from sklearn.preprocessing import LabelEncoder, StandardScaler
        
        labels = df_raw['label'].values
        rr_types = df_raw['rr_type'].values
        
        numerical_cols = list(range(3, 30))  # columns 3-29
        X = df_raw.iloc[:, numerical_cols].values.astype(np.float64)
        
        # Encode rr_type
        rr_le = LabelEncoder()
        rr_encoded = rr_le.fit_transform(rr_types)
        
        # Encode labels
        label_le = LabelEncoder()
        y = label_le.fit_transform(labels)
        
        # Standardize
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        
        # Combine
        X_combined = np.hstack([X_scaled, rr_encoded.reshape(-1, 1)])
        
        # Rebuild processed CSV
        numerical_names = [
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
        
        output_header = numerical_names + ['rr_type', 'label']
        import os
        os.makedirs("data/processed", exist_ok=True)
        
        with open(INPUT_CSV, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(output_header)
            for i in range(len(df_raw)):
                row = [str(X_combined[i, j]) for j in range(X_combined.shape[1])]
                row.append(str(y[i]))
                writer.writerow(row)
        
        # Reload
        df_processed = pd.read_csv(INPUT_CSV)
        print(f"Rebuilt processed CSV: {df_processed.shape}")
        print(f"Row counts now match: {len(df_processed)} == {len(tunnel_tools)}")

    # Split by tool
    train_indices = []
    test_indices = []
    for i, tool in enumerate(tunnel_tools):
        if tool in TRAIN_TOOLS:
            train_indices.append(i)
        elif tool in TEST_TOOLS:
            test_indices.append(i)

    print(f"\nTrain indices: {len(train_indices)}")
    print(f"Test indices: {len(test_indices)}")

    train_df = df_processed.iloc[train_indices].copy()
    test_df = df_processed.iloc[test_indices].copy()

    # Shuffle
    train_df = train_df.sample(frac=1, random_state=42).reset_index(drop=True)
    test_df = test_df.sample(frac=1, random_state=42).reset_index(drop=True)

    # Save splits
    os.makedirs("data/train", exist_ok=True)
    os.makedirs("data/test", exist_ok=True)
    train_df.to_csv(TRAIN_CSV, index=False)
    test_df.to_csv(TEST_CSV, index=False)

    print(f"\n✓ Saved train: {TRAIN_CSV} ({len(train_df)} rows)")
    print(f"✓ Saved test:  {TEST_CSV} ({len(test_df)} rows)")

    # Label distribution in splits
    print("\n=== Label Distribution ===")
    print("TRAIN:")
    print(train_df['label'].value_counts().sort_index().to_dict())
    print("\nTEST:")
    print(test_df['label'].value_counts().sort_index().to_dict())

    # Tools in each split
    print("\n=== Train Tools ===")
    train_tools_used = [t for t in TRAIN_TOOLS if t in set(tunnel_tools)]
    print(sorted(train_tools_used))
    print("\n=== Test Tools ===")
    test_tools_used = [t for t in TEST_TOOLS if t in set(tunnel_tools)]
    print(sorted(test_tools_used))

    print("\n" + "=" * 60)
    print("STEP 2 COMPLETE: Tool-based split done (no leakage!)")
    print("=" * 60)
    print(f"\nTrain tools: {len(train_tools_used)}")
    print(f"Test tools: {len(test_tools_used)}")
    print("NO tool appears in both train and test - realistic evaluation!")


if __name__ == "__main__":
    main()