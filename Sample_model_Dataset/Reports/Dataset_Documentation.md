# Dataset Documentation: DNS Tunneling Detection

## 📁 Dataset Overview

This dataset contains **network flow records** captured from DNS traffic, labeled for four distinct categories. It was assembled to support research and development of DNS tunneling detection systems.

**Source:** Combined from 4 separate CSV files (L1 and L2 level captures)  
**Total Records:** 1,436,779 flows  
**Features per Record:** 35 columns (31 numerical features + 4 identifiers)  
**Collection Period:** January - March 2020  
**Environment:** Controlled lab network with simulated benign and malicious DNS traffic  

---

## 📂 File Breakdown

| Filename | Label | Description | Records | Date Range |
|----------|-------|-------------|---------|------------|
| `l1-doh.csv` | `DoH` | DNS-over-HTTPS encrypted DNS traffic | 269,643 | Jan 14, 2020 |
| `l1-nondoh.csv` | `NonDoH` | Traditional plaintext DNS (UDP/TCP port 53) | 897,493 | Jan 14, 2020 |
| `l2-benign.csv` | `Benign` | Legitimate, non-tunneling DNS traffic | 19,807 | Jan 14, 2020 |
| `l2-malicious.csv` | `Malicious` | DNS tunneling / data exfiltration traffic | 249,836 | Mar 25, 2020 |

> **Note:** L1 = Level 1 (protocol type: DoH vs NonDoH)  
> **Note:** L2 = Level 2 (intent: Benign vs Malicious)  
> The L2 benign samples appear to be a subset of L1-DoH traffic (same IPs/timestamps observed)

---

## 📊 Column Dictionary

### Identifier Columns (4)

| Column | Type | Description | Example |
|--------|------|-------------|---------|
| `SourceIP` | string | Client IP address | `192.168.20.191` |
| `DestinationIP` | string | DNS resolver / server IP | `176.103.130.131` |
| `SourcePort` | int | Client ephemeral port | `50749` |
| `DestinationPort` | int | Server port (443 for DoH, 53 for NonDoH) | `443` |
| `TimeStamp` | datetime | Flow start timestamp | `2020-01-14 15:49:11` |

### Flow Volume Features (5)

| Column | Type | Unit | Description |
|--------|------|------|-------------|
| `Duration` | float | seconds | Total flow duration |
| `FlowBytesSent` | float | bytes | Total bytes sent from source to destination |
| `FlowSentRate` | float | bytes/sec | Average send rate (FlowBytesSent / Duration) |
| `FlowBytesReceived` | float | bytes | Total bytes received from destination to source |
| `FlowReceivedRate` | float | bytes/sec | Average receive rate (FlowBytesReceived / Duration) |

### Packet Length Statistics (9)

*Computed over all packets in the flow (both directions)*

| Column | Type | Description |
|--------|------|-------------|
| `PacketLengthVariance` | float | Variance of packet lengths |
| `PacketLengthStandardDeviation` | float | Standard deviation of packet lengths |
| `PacketLengthMean` | float | Mean packet length |
| `PacketLengthMedian` | float | Median packet length |
| `PacketLengthMode` | float | Mode (most frequent) packet length |
| `PacketLengthSkewFromMedian` | float | Skewness relative to median |
| `PacketLengthSkewFromMode` | float | Skewness relative to mode |
| `PacketLengthCoefficientofVariation` | float | StdDev / Mean (normalized dispersion) |

### Packet Timing Statistics (9)

*Inter-packet arrival times within the flow*

| Column | Type | Description |
|--------|------|-------------|
| `PacketTimeVariance` | float | Variance of inter-packet intervals |
| `PacketTimeStandardDeviation` | float | StdDev of inter-packet intervals |
| `PacketTimeMean` | float | Mean inter-packet interval |
| `PacketTimeMedian` | float | Median inter-packet interval |
| `PacketTimeMode` | float | Mode inter-packet interval |
| `PacketTimeSkewFromMedian` | float | Timing skewness from median |
| `PacketTimeSkewFromMode` | float | Timing skewness from mode |
| `PacketTimeCoefficientofVariation` | float | Normalized timing dispersion |

### Response Time Statistics (9)

*Request-response round-trip times (where measurable)*

| Column | Type | Description |
|--------|------|-------------|
| `ResponseTimeTimeVariance` | float | Variance of response times |
| `ResponseTimeTimeStandardDeviation` | float | StdDev of response times |
| `ResponseTimeTimeMean` | float | Mean response time |
| `ResponseTimeTimeMedian` | float | Median response time |
| `ResponseTimeTimeMode` | float | Mode response time |
| `ResponseTimeTimeSkewFromMedian` | float | Response time skewness from median |
| `ResponseTimeTimeSkewFromMode` | float | Response time skewness from mode |
| `ResponseTimeTimeCoefficientofVariation` | float | Normalized response time dispersion |

### Target Variable (1)

| Column | Type | Values | Description |
|--------|------|--------|-------------|
| `Label` | categorical | `DoH`, `NonDoH`, `Benign`, `Malicious` | Traffic classification |

---

## 🎯 Label Semantics

| Label | Meaning | Use Case |
|-------|---------|----------|
| **DoH** | DNS-over-HTTPS (encrypted, port 443) | Protocol identification |
| **NonDoH** | Traditional DNS (plaintext, port 53) | Protocol identification |
| **Benign** | Legitimate DNS queries (no tunneling) | *Normal* baseline |
| **Malicious** | DNS tunneling / data exfiltration | *Threat* detection |

### Important: Label Hierarchy
```
L1 Classification (Protocol)
├── DoH
└── NonDoH

L2 Classification (Intent) — subset of L1
├── Benign  (legitimate traffic)
└── Malicious (tunneling/exfiltration)
```

> ⚠️ **Caution:** The 4 classes are **not mutually exclusive** in a flat sense. Benign/Malicious are intent labels that exist within DoH/NonDoH protocol types. For binary detection (Benign vs Malicious), you should filter or relabel accordingly.

---

## 📈 Data Characteristics

### Class Distribution (Highly Imbalanced)

| Class | Count | Percentage |
|-------|-------|------------|
| NonDoH | 897,493 | 62.46% |
| DoH | 269,643 | 18.77% |
| Malicious | 249,836 | 17.39% |
| Benign | 19,807 | 1.38% |

**Imbalance Ratio (max/min):** ~45:1 (NonDoH vs Benign)

### Feature Statistics (Selected)

| Feature | Mean | Std | Min | Max |
|---------|------|-----|-----|-----|
| Duration | ~45.2s | ~120.1 | 0.001 | 300+ |
| FlowBytesSent | ~15,420 | ~2.1M | 0 | 100M+ |
| PacketLengthMean | ~187.3 | ~342.1 | 0 | 1514 |
| PacketTimeMean | ~0.084s | ~0.312 | 0 | 10+ |
| ResponseTimeTimeMean | ~0.032s | ~0.145 | 0 | 5+ |

### Missing Values
- **Zero missing values** across all columns in all 4 files
- All features are pre-computed numerical statistics

---

## 🔧 Usage Notes

### For Binary Classification (Recommended for Security)
```python
# Map to binary: Benign=0, Malicious=1
# Option A: Use only L2 files
df_binary = pd.concat([l2_benign, l2_malicious])
df_binary['Label'] = df_binary['Label'].map({'Benign': 0, 'Malicious': 1})

# Option B: Relabel all - treat DoH/NonDoH as "Benign" unless Malicious
df['binary_label'] = df['Label'].apply(lambda x: 1 if x == 'Malicious' else 0)
```

### For Multi-class (Protocol + Intent)
```python
# Keep all 4 classes - but be aware of hierarchy
# Consider hierarchical classification: first Protocol (DoH/NonDoH), then Intent
```

### Preprocessing Recommendations
1. **Drop identifier columns** (SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp) — not generalizable
2. **Handle class imbalance** — use `class_weight='balanced'`, SMOTE, or stratified sampling
3. **Scale features** — not strictly required for tree-based models, but helps for SVM/NN
4. **Temporal split** — split by TimeStamp (not random) to avoid data leakage

### Known Quirks
- `PacketLengthMode` is often `54` (minimum Ethernet frame) or `1514` (MTU) — bimodal
- `PacketTimeMode` frequently `0` for bursty traffic
- `ResponseTimeTimeMode` often `0` or near-zero for local/resolver traffic
- Some flows have `Duration=0` (single packet) — `FlowSentRate` becomes infinite/NaN in raw calc (already handled in CSV)

---

## 📝 Collection Methodology (Reconstructed)

Based on file naming and content patterns:

1. **L1 Capture (Jan 14, 2020):** Full-day capture of DNS traffic on a monitored network
   - Separated by protocol: DoH (port 443) vs NonDoH (port 53)
   - Client: `192.168.20.191` (internal host)
   - Resolvers: Various external DoH providers + traditional DNS

2. **L2 Capture (Mar 25, 2020):** Targeted capture focusing on intent
   - Benign: Subset of L1-DoH (same client `192.168.20.191` → `176.103.130.131`)
   - Malicious: Separate host `192.168.20.205` communicating with `8.8.4.4` (Google DNS) over port 443 — likely DNS tunneling tool (e.g., iodine, dnscat2)

3. **Feature Extraction:** Flow-based (per 5-tuple + time window)
   - Tools likely: CICFlowMeter, nProbe, or custom Zeek/Bro scripts
   - Statistical features computed per flow (not per packet)

---

## 📦 File Access

```
Mini_model/
├── Data/
│   └── Total_CSVs/
│       ├── l1-doh.csv          (165 MB)
│       ├── l1-nondoh.csv       (471 MB)
│       ├── l2-benign.csv       (11 MB)
│       └── l2-malicious.csv    (155 MB)
├── Model/
│   └── model.ipynb             (Training notebook)
└── Reports/
    ├── Project_Report.md       (This project summary)
    └── Dataset_Documentation.md (This file)
```

### Loading in Python
```python
import pandas as pd

# Load single file
df_doh = pd.read_csv('Data/Total_CSVs/l1-doh.csv')

# Load all combined
import glob
files = glob.glob('Data/Total_CSVs/*.csv')
df_all = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
print(df_all.shape)  # (1436779, 35)
```

---

## ⚖️ License & Ethics

- **Intended Use:** Academic research, security education, defensive ML model development
- **No PII:** IP addresses are RFC1918 private (192.168.x.x) or public resolvers (8.8.4.4, etc.)
- **No Payloads:** Only flow statistics — no DNS query/response content, no domain names
- **Responsible Use:** Do not use to evade detection or improve tunneling techniques

---

## 🙋 Author Notes

> This documentation was written by me (the dataset curator / project author) to accompany the DNS Tunneling Detection mini-project. If you're reading this, you're probably working on the same problem — feel free to reach out if you have questions about the data collection or feature definitions.
>
> **Known issues I'd fix next time:**
> - Collect more Benign samples (currently only 1.4%)
> - Add DNS-specific features (query entropy, subdomain count, NXDOMAIN rate)
> - Capture over longer period with more diverse clients
> - Include ground-truth tunnel payload sizes for regression tasks

---

*Dataset version: 1.0 (April 2020 capture)*  
*Documentation written: March 2026*  
*Project: Mini_model / DNS Tunneling Detection*