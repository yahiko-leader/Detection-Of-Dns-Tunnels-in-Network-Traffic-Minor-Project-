import pandas as pd
import pickle
import json

INPUT = "dns_features.csv"
OUTPUT = "dns_features_ready.csv"
SCALER_PATH = "minmax_scaler.pkl"
LABEL_ENCODER_PATH = "label_encoder.json"

df = pd.read_csv(INPUT)

# 1. Remove fqdn column
if "fqdn" in df.columns:
    df = df.drop(columns=["fqdn"])

# 2. Identify target and categorical columns
target_col = "label" if "label" in df.columns else None
cat_cols = df.select_dtypes(include=["object", "string"]).columns.tolist()
if target_col and target_col in cat_cols:
    cat_cols.remove(target_col)

# Drop other non-numeric categorical columns (cannot min-max scale strings)
if cat_cols:
    df = df.drop(columns=cat_cols)

# 3. Label-encode the target column (strings -> integers)
label_encoder = {}
if target_col:
    unique_labels = sorted(df[target_col].unique().tolist())
    label_encoder = {lbl: i for i, lbl in enumerate(unique_labels)}
    df[target_col] = df[target_col].map(label_encoder)

# 4. Min-max scale all remaining numeric feature columns (exclude target)
feature_cols = [c for c in df.columns if c != target_col]
scaler_params = {}
for c in feature_cols:
    col_min = df[c].min()
    col_max = df[c].max()
    scaler_params[c] = (col_min, col_max)
    if col_max - col_min == 0:
        df[c] = 0.0
    else:
        df[c] = (df[c] - col_min) / (col_max - col_min)

# 5. Save
df.to_csv(OUTPUT, index=False)
with open(SCALER_PATH, "wb") as f:
    pickle.dump(scaler_params, f)
with open(LABEL_ENCODER_PATH, "w") as f:
    json.dump(label_encoder, f)

print(f"Saved: {OUTPUT}")
print(f"Scaler params saved: {SCALER_PATH}")
print(f"Label encoder saved: {LABEL_ENCODER_PATH}")
print(f"Dropped fqdn + categorical: {cat_cols}")
print(f"Label mapping: {label_encoder}")
print(f"Features normalized to [0,1]: {len(feature_cols)}")
print(f"Rows: {len(df)}, Columns: {df.columns.tolist()}")
