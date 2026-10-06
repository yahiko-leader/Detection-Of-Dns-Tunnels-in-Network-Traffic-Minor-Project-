#!/usr/bin/env python3
"""
DNS Tunnel Detection Feature Extraction (tshark-based, fast)
Row granularity: one row per (pcap file, queried FQDN).

Features extracted:
  1. domain_shannon_entropy
  2. fqdn_length / subdomain_length
  3. label_count / consonant_ratio
  4. meaningful_substring_ratio
  5. rr_type (DNS query/resource-record type)
  6. discrete packet length bins (0-100,100-200,200-400,400-800,800+)
  7. access_misscount / access_hit_ratio / cache_hit_ratio
  8. unique_hostnames_per_domain (unique FQDNs per registered domain)
  9. query_inter_arrival (mean/std/min/max)
 10. response_latency_rtt (mean/std/min/max)
 11. request_response_byte_ratio
"""

import os
import glob
import math
import bisect
import subprocess
from collections import Counter

import numpy as np
import pandas as pd

BASE = "DNS-Tunnel-Datasets-main"
OUTPUT = "dns_features.csv"

VOWELS = set("aeiouAEIOU")

MEANINGFUL_WORDS = {
    "www", "mail", "ftp", "smtp", "pop", "imap", "dns", "ns", "mx", "cname",
    "com", "net", "org", "edu", "gov", "mil", "io", "co", "ai", "dev", "info",
    "google", "facebook", "amazon", "microsoft", "apple", "github", "cloudflare",
    "akamai", "fastly", "cdn", "static", "assets", "media", "img", "images",
    "api", "app", "blog", "shop", "store", "news", "support", "help", "docs",
    "test", "staging", "prod", "production", "admin", "portal", "login",
    "signin", "signup", "register", "account", "user", "profile", "search",
    "email", "calendar", "drive", "maps", "youtube", "twitter", "linkedin",
    "instagram", "whatsapp", "telegram", "slack", "zoom", "teams", "meet",
    "skype", "discord", "reddit", "wikipedia", "stackoverflow", "gitlab",
    "bitbucket", "docker", "kubernetes", "aws", "azure", "gcp", "cloud",
    "server", "database", "sql", "mysql", "postgres", "mongo", "redis",
    "elastic", "kibana", "grafana", "prometheus", "jenkins", "jira",
    "confluence", "sharepoint", "office", "outlook", "onedrive", "adobe",
    "salesforce", "oracle", "sap", "ibm", "cisco", "vmware", "dell", "hp",
    "intel", "amd", "nvidia", "samsung", "netflix", "spotify", "uber",
    "airbnb", "stripe", "paypal", "coinbase", "shopify", "twilio",
    "sendgrid", "digitalocean", "linode", "vultr", "hetzner", "ovh",
    "sourceforge", "npm", "yarn", "pypi", "maven", "helm", "terraform",
    "ansible", "travis", "circleci", "splunk", "datadog", "newrelic",
    "jaeger", "zipkin", "loki", "tempo", "cdnjs", "unpkg", "jsdelivr",
    "doubleclick", "googlesyanager", "googleapis", "gstatic", "analytics",
    "tracking", "metrics", "stats", "ad", "ads", "banner", "click", "track",
    "download", "upload", "files", "file", "data", "backup", "cdn1", "edge",
    "origin", "node", "cluster", "gateway", "proxy", "vpn", "remote", "ssh",
    "git", "svn", "repo", "artifact", "registry", "mirror", "cache",
    "beta", "alpha", "demo", "sandbox", "local", "internal", "intranet",
    "extranet", "home", "forum", "community", "social", "chat", "msg",
    "message", "notify", "alert", "status", "health", "monitor", "uptime",
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def consonant_ratio(s: str) -> float:
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if c not in VOWELS) / len(letters)


def meaningful_substring_ratio(domain: str) -> float:
    labels = [l for l in domain.lower().split(".") if l]
    if not labels:
        return 0.0
    hits = 0
    for label in labels:
        if label in MEANINGFUL_WORDS:
            hits += 1
        elif any(w in label and len(w) > 2 for w in MEANINGFUL_WORDS):
            hits += 1
    return hits / len(labels)


def parent_domain(domain: str) -> str:
    labels = domain.strip(".").split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return domain


def match_rtt(query_times, response_times):
    """Greedy two-pointer match of queries to responses -> list of RTTs."""
    rts = sorted(response_times)
    used = [False] * len(rts)
    rtts = []
    matched_qidx = []  # query index (in sorted order) that each matched rtt belongs to
    for qi, qt in enumerate(sorted(query_times)):
        i = bisect.bisect_left(rts, qt)
        while i < len(rts) and used[i]:
            i += 1
        if i < len(rts):
            used[i] = True
            rtts.append(rts[i] - qt)
            matched_qidx.append(qi)
    return rtts, matched_qidx


def packet_bins(lengths):
    bins = np.zeros(5, dtype=int)
    for L in lengths:
        if L <= 100:
            bins[0] += 1
        elif L <= 200:
            bins[1] += 1
        elif L <= 400:
            bins[2] += 1
        elif L <= 800:
            bins[3] += 1
        else:
            bins[4] += 1
    return bins


def extract_tsv(pcap_path: str) -> pd.DataFrame:
    """Run tshark once per file, return DataFrame of DNS packets."""
    fields = [
        "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "ip.dst",
        "-e", "udp.srcport", "-e", "udp.dstport",
        "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "dns.flags.response",
        "-e", "dns.qry.name", "-e", "dns.qry.type",
        "-e", "frame.len",
    ]
    cmd = ["tshark", "-r", pcap_path, "-Y", "dns", "-T", "fields",
           "-E", "separator=\t", "-E", "quote=n", "-E", "occurrence=f"] + fields
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(res.stderr[:500])

    rows = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 12:
            parts += [""] * (12 - len(parts))
        rows.append(parts)

    df = pd.DataFrame(rows, columns=[
        "time", "ip_src", "ip_dst", "udp_sport", "udp_dport",
        "tcp_sport", "tcp_dport", "is_response", "qname", "qtype", "frame_len",
        "_pad",
    ])
    df = df[df["qname"].astype(str).str.len() > 0].copy()
    df["time"] = pd.to_numeric(df["time"], errors="coerce")
    df["frame_len"] = pd.to_numeric(df["frame_len"], errors="coerce")
    df = df.dropna(subset=["time", "frame_len"])
    df["is_response"] = df["is_response"].str.strip().str.lower().isin(["true", "1"])
    df["qname"] = df["qname"].str.strip().str.rstrip(".").str.lower()
    df["qtype"] = pd.to_numeric(df["qtype"], errors="coerce").fillna(0).astype(int)
    df["sport"] = df["udp_sport"].where(df["udp_sport"] != "", df["tcp_sport"]).fillna("")
    df["dport"] = df["udp_dport"].where(df["udp_dport"] != "", df["tcp_dport"]).fillna("")
    df = df[df["qname"] != ""]
    return df[["time", "ip_src", "ip_dst", "sport", "dport",
               "is_response", "qname", "qtype", "frame_len"]]


def features_per_fqdn(g: pd.DataFrame, fqdn: str, pcap_file: str, label: str) -> dict:
    q = g[~g["is_response"]]
    r = g[g["is_response"]]

    query_times = sorted(q["time"].tolist())
    response_times = sorted(r["time"].tolist())
    q_lens = q["frame_len"].astype(int).tolist()
    r_lens = r["frame_len"].astype(int).tolist()
    all_lens = q_lens + r_lens

    n_q, n_r = len(q_lens), len(r_lens)

    # --- Query inter-arrival ---
    if len(query_times) >= 2:
        intervals = np.diff(query_times)
        ia_mean, ia_std = float(np.mean(intervals)), float(np.std(intervals))
        ia_min, ia_max = float(np.min(intervals)), float(np.max(intervals))
    else:
        ia_mean = ia_std = ia_min = ia_max = 0.0

    # --- Response latency (RTT) ---
    rtts, matched_qidx = match_rtt(query_times, response_times)
    if rtts:
        rtt_mean = float(np.mean(rtts))
        rtt_std = float(np.std(rtts))
        rtt_min, rtt_max = float(np.min(rtts)), float(np.max(rtts))
    else:
        rtt_mean = rtt_std = rtt_min = rtt_max = 0.0

    # --- Access / cache metrics ---
    #   access_misscount   = queries with no matching response (unanswered misses)
    #   access_hit_ratio   = answered queries / total queries
    #   cache_hit_ratio    = responses matched to *repeat* queries (domain already
    #                        seen before in this file) / total responses
    answered = len(rtts)
    duplicate_answered = sum(1 for qi in matched_qidx if qi >= 1)
    access_miss = n_q - answered
    access_hit_ratio = answered / n_q if n_q else 0.0
    cache_hit_ratio = duplicate_answered / n_r if n_r else 0.0

    # --- Request / response byte ratio ---
    req_b, resp_b = sum(q_lens), sum(r_lens)
    byte_ratio = req_b / resp_b if resp_b else 0.0

    # --- RR type: most common qtype for this fqdn ---
    rr_type = int(Counter(g["qtype"]).most_common(1)[0][0]) if n_q else 0

    bins = packet_bins(all_lens)
    entropy = shannon_entropy(fqdn)
    labels = [l for l in fqdn.split(".") if l]

    return {
        "pcap_file": pcap_file,
        "label": label,
        "fqdn": fqdn,
        "parent_domain": parent_domain(fqdn),
        "domain_shannon_entropy": round(entropy, 6),
        "fqdn_length": len(fqdn),
        "subdomain_length": len(".".join(labels[:-2])) if len(labels) > 2 else 0,
        "label_count": len(labels),
        "consonant_ratio": round(consonant_ratio(fqdn), 6),
        "meaningful_substring_ratio": round(meaningful_substring_ratio(fqdn), 6),
        "rr_type": rr_type,
        "pkt_len_bin_0_100": int(bins[0]),
        "pkt_len_bin_100_200": int(bins[1]),
        "pkt_len_bin_200_400": int(bins[2]),
        "pkt_len_bin_400_800": int(bins[3]),
        "pkt_len_bin_800_plus": int(bins[4]),
        "access_misscount": int(access_miss),
        "access_hit_ratio": round(access_hit_ratio, 6),
        "cache_hit_ratio": round(cache_hit_ratio, 6),
        "query_count": n_q,
        "response_count": n_r,
        "query_inter_arrival_mean": round(ia_mean, 6),
        "query_inter_arrival_std": round(ia_std, 6),
        "query_inter_arrival_min": round(ia_min, 6),
        "query_inter_arrival_max": round(ia_max, 6),
        "response_latency_rtt_mean": round(rtt_mean, 6),
        "response_latency_rtt_std": round(rtt_std, 6),
        "response_latency_rtt_min": round(rtt_min, 6),
        "response_latency_rtt_max": round(rtt_max, 6),
        "request_response_byte_ratio": round(byte_ratio, 6),
    }


def label_for(path: str) -> str:
    rel = os.path.relpath(path, BASE)
    top = rel.split(os.sep)[0]
    return {"normal": "normal", "unkownTunnel": "unknownTunnel"}.get(top, top)


def main():
    pcaps = sorted(glob.glob(os.path.join(BASE, "**", "*.pcap"), recursive=True))
    print(f"Found {len(pcaps)} pcap files")

    all_rows = []
    for i, pcap in enumerate(pcaps, 1):
        label = label_for(pcap)
        fname = os.path.relpath(pcap, BASE)
        try:
            df = extract_tsv(pcap)
            if df.empty:
                print(f"[{i}/{len(pcaps)}] {fname}: no DNS packets, skipped")
                continue
            n_rows = 0
            for fqdn, g in df.groupby("qname"):
                rec = features_per_fqdn(g, fqdn, fname, label)
                all_rows.append(rec)
                n_rows += 1
            print(f"[{i}/{len(pcaps)}] {fname}: {len(df)} DNS pkts -> {n_rows} fqdn rows")
        except Exception as e:
            print(f"[{i}/{len(pcaps)}] {fname}: ERROR {e}")

    out = pd.DataFrame(all_rows)

    # unique hostnames per registered domain (computed per pcap file)
    out["unique_hostnames_per_domain"] = out.groupby(
        ["pcap_file", "parent_domain"]
    )["fqdn"].transform("nunique")

    # reorder columns: identifiers first
    cols = ["pcap_file", "label", "fqdn", "parent_domain"] + [
        c for c in out.columns if c not in ("pcap_file", "label", "fqdn", "parent_domain")
    ]
    out = out[cols]

    out.to_csv(OUTPUT, index=False)
    print(f"\nSaved {len(out)} rows x {len(out.columns)} cols -> {OUTPUT}")
    print("\nLabel distribution (rows):")
    print(out["label"].value_counts().to_string())
    print("\nLabel distribution (unique files):")
    print(out.drop_duplicates("pcap_file")["label"].value_counts().to_string())
    print("\nColumns:")
    for c in out.columns:
        print(f"  {c}")


if __name__ == "__main__":
    main()
