# DNS Tunneling Detection - Mini Project Report

## Project Overview

This mini project explores the detection of **DNS Tunneling** in network traffic using machine learning. DNS tunneling is a technique where attackers encode data from other protocols (like HTTP, SSH, etc.) within DNS queries and responses to bypass firewalls and exfiltrate data. The goal here is to build a baseline classifier that can distinguish between normal DNS traffic and suspicious/tunneling traffic.

---

## Dataset Summary

The dataset consists of **4 CSV files** located in `Data/Total_CSVs/`:

| File | Description | Records |
|------|-------------|---------|
| `l1-doh.csv` | DNS over HTTPS (DoH) traffic | 269,643 |
| `l1-nondoh.csv` | Traditional DNS (Non-DoH) traffic | 897,493 |
| `l2-benign.csv` | Benign DNS traffic (legitimate) | 19,807 |
| `l2-malicious.csv` | Malicious DNS tunneling traffic | 249,836 |

**Combined Dataset Shape:** 1,436,779 rows × 35 columns

### Features (31 numerical features + 4 identifier columns)

The dataset captures **flow-level network statistics** for each DNS conversation:

| Category | Features |
|----------|----------|
| **Flow Identifiers** | SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp |
| **Flow Volume** | Duration, FlowBytesSent, FlowSentRate, FlowBytesReceived, FlowReceivedRate |
| **Packet Length Stats** | Variance, StdDev, Mean, Median, Mode, Skew (from median/mode), Coefficient of Variation |
| **Packet Timing Stats** | Variance, StdDev, Mean, Median, Mode, Skew (from median/mode), Coefficient of Variation |
| **Response Time Stats** | Variance, StdDev, Mean, Median, Mode, Skew (from median/mode), Coefficient of Variation |
| **Target** | **Label** (4 classes: DoH, NonDoH, Benign, Malicious) |

---

## Methodology

### Data Preparation
1. **Loaded all 4 CSVs** and combined into a single DataFrame
2. **Dropped non-numeric identifier columns** (IPs, ports, timestamp) — kept only behavioral features
3. **Target variable:** `Label` (4-class classification)
4. **Train/Test Split:** 80/20 split with `random_state=42` for reproducibility

### Model
- **Algorithm:** Random Forest Classifier (sklearn)
- **Parameters:** Default hyperparameters (n_estimators=100, random_state=42)
- **Why Random Forest?** Handles mixed feature scales well, robust to outliers, provides feature importance, good baseline for tabular data

---

## Results

### Overall Performance
- **Test Accuracy:** **66.12%**

### Class Distribution (Imbalanced)
| Class | Training Samples | Percentage |
|-------|------------------|------------|
| NonDoH | ~717,994 | 62.5% |
| DoH | ~215,714 | 18.8% |
| Malicious | ~199,869 | 17.4% |
| Benign | ~15,846 | 1.4% |

> ⚠️ **Note:** Significant class imbalance — Benign class is severely underrepresented (only ~1.4%). This likely impacts per-class performance.

### Top 10 Most Important Features
The model relies most heavily on timing and packet length statistics:

1. **PacketTimeMean** (0.0569) — Average inter-packet timing
2. **PacketTimeMedian** (0.0536) — Median inter-packet timing
3. **ResponseTimeTimeMedian** (0.0529) — Median response time
4. **PacketLengthStandardDeviation** (0.0480) — Variability in packet sizes
5. **Duration** (0.0462) — Flow duration
6. **PacketTimeStandardDeviation** (0.0439) — Timing variability
7. **PacketLengthVariance** (0.0438) — Packet size variance
8. **FlowBytesSent** (0.0403) — Outbound traffic volume
9. **FlowBytesReceived** (0.0390) — Inbound traffic volume

**Insight:** Timing patterns (packet intervals, response times) are more discriminative than raw volume metrics for detecting DNS tunneling.

---

## Key Findings

| Finding | Explanation |
|---------|-------------|
| **Timing features dominate** | Packet timing statistics (mean, median, std) are top predictors — tunneling traffic has distinct timing patterns |
| **Class imbalance hurts Benign detection** | With only 1.4% benign samples, the model likely struggles to learn this class |
| **66% accuracy is a decent baseline** | For a 4-class problem with default RF on imbalanced data, this is a reasonable starting point |
| **DoH vs NonDoH separable** | These two classes (largest) are likely well-separated by encryption/port patterns |
| **Malicious detection needs work** | Tunneling traffic may mimic legitimate patterns; more sophisticated features needed |

---

## Limitations & Future Improvements

| Area | Suggested Improvement |
|------|----------------------|
| **Class Balancing** | Use SMOTE, class weights, or undersampling to handle imbalance |
| **Feature Engineering** | Add DNS-specific features (query length, entropy, subdomain count, NXDOMAIN rate) |
| **Model Comparison** | Try XGBoost, LightGBM, or neural networks for better performance |
| **Evaluation Metrics** | Use per-class Precision/Recall/F1, ROC-AUC, confusion matrix — not just accuracy |
| **Temporal Validation** | Split by time (not random) to simulate real-world deployment |
| **Binary Framing** | Reframe as Benign vs Malicious (merge DoH/NonDoH) for security use case |

---

## Conclusion

This mini-project demonstrates that **network flow features alone can detect DNS tunneling patterns with ~66% accuracy**. The Random Forest baseline shows that timing-based features (packet intervals, response times) are the strongest signals. However, the severe class imbalance and modest accuracy indicate significant room for improvement — particularly through better feature engineering, class balancing, and more sophisticated modeling approaches.

**Next Steps:** Apply class balancing, engineer DNS-specific features, and evaluate with per-class metrics before considering production deployment.

---

*Report generated from `Model/model.ipynb` — Mini Project for DNS Tunneling Detection*