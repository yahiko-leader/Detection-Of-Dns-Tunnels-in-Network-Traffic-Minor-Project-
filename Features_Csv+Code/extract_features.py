#!/usr/bin/env python3
"""
Extract DNS tunneling features from PCAP files.
Features:
1. Access Miss Count (AMC)
2. Access Hit Ratio (AHR)
3. Cache Hit Ratio (CHR)
4. Unique Hostnames per Domain
5. Query Inter-Arrival Variance
6. Response Latency (RTT)
7. Request / Response Byte Ratio
Plus additional features for better detection.
"""

import os
import sys
import pandas as pd
import numpy as np
from collections import defaultdict, Counter
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP, UDP, Ether


def extract_domain_parts(qname):
    """Extract domain and subdomain parts from a query name."""
    if isinstance(qname, bytes):
        qname_str = qname.decode('utf-8', errors='ignore')
    else:
        qname_str = str(qname)
    qname_str = qname_str.rstrip('.')
    parts = qname_str.split('.')
    if len(parts) >= 2:
        domain = '.'.join(parts[-2:])
        subdomain = '.'.join(parts[:-2])
    else:
        domain = qname_str
        subdomain = ''
    return domain, subdomain, qname_str


def shannon_entropy(s):
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0
    counts = Counter(s)
    length = len(s)
    return -sum((c/length) * np.log2(c/length) for c in counts.values())


def vowel_consonant_ratio(s):
    """Calculate vowel to consonant ratio in a string (letters only)."""
    if not s:
        return 0
    vowels = set('aeiouAEIOU')
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0
    vowel_count = sum(1 for c in letters if c in vowels)
    consonant_count = len(letters) - vowel_count
    return vowel_count / consonant_count if consonant_count > 0 else 0


def digit_ratio(s):
    """Calculate ratio of digits to total characters."""
    if not s:
        return 0
    digits = sum(1 for c in s if c.isdigit())
    return digits / len(s)


def unique_char_ratio(s):
    """Ratio of unique characters to total length."""
    if not s:
        return 0
    return len(set(s)) / len(s)


def longest_subdomain_label(subdomain):
    """Length of the longest label in subdomain."""
    if not subdomain:
        return 0
    labels = subdomain.split('.')
    return max(len(label) for label in labels) if labels else 0


def subdomain_label_count(subdomain):
    """Number of labels in subdomain."""
    if not subdomain:
        return 0
    return len(subdomain.split('.'))


def process_pcap_file(pcap_path, label):
    """Process a single PCAP file and extract features."""
    try:
        pkts = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading {pcap_path}: {e}")
        return None

    queries = {}
    responses = {}
    query_times = []
    query_byte_counts = []
    response_byte_counts = []
    matched_pairs = []
    domains = defaultdict(set)
    domain_query_counts = defaultdict(int)
    domain_subdomains = defaultdict(set)  # domain -> set of subdomains
    cache_hits = 0
    cache_misses = 0
    
    # Additional tracking
    rcode_counts = Counter()
    qtype_counts = Counter()
    ttl_values = []
    unique_src_ips = set()
    unique_dst_ips = set()
    dns_flags = {'tc': 0, 'rd': 0, 'ra': 0, 'ad': 0, 'cd': 0}
    subdomain_depths = []
    subdomain_entropies = []
    subdomain_lengths = []
    subdomain_vc_ratios = []
    subdomain_digit_ratios = []
    subdomain_unique_char_ratios = []
    subdomain_longest_labels = []
    subdomain_label_counts = []
    query_lengths = []
    response_lengths = []
    full_qnames = []
    unique_qnames = set()
    edns0_present = 0
    first_query_time = None
    last_query_time = None
    
    # For burstiness
    query_intervals = []
    prev_query_time = None

    for pkt in pkts:
        if not pkt.haslayer(DNS):
            continue

        dns = pkt[DNS]
        dns_id = dns.id

        if IP in pkt:
            unique_src_ips.add(pkt[IP].src)
            unique_dst_ips.add(pkt[IP].dst)

        if dns.qr == 0 and dns.qdcount > 0:  # Query
            for q in dns.qd:
                qname = q.qname
                qtype = q.qtype
                domain, subdomain, full_qname = extract_domain_parts(qname)
                query_len = len(pkt)
                query_times.append(pkt.time)
                query_byte_counts.append(query_len)
                query_lengths.append(query_len)
                queries[dns_id] = (pkt.time, qname, query_len, domain, subdomain, full_qname, qtype)
                domains[domain].add(full_qname)
                domain_query_counts[domain] += 1
                domain_subdomains[domain].add(subdomain)
                qtype_counts[qtype] += 1
                full_qnames.append(full_qname)
                unique_qnames.add(full_qname)
                
                if first_query_time is None:
                    first_query_time = pkt.time
                last_query_time = pkt.time
                
                if prev_query_time is not None:
                    query_intervals.append(float(pkt.time - prev_query_time))
                prev_query_time = pkt.time
                
                # Subdomain analysis
                if subdomain:
                    subdomain_depths.append(len(subdomain.split('.')))
                    subdomain_entropies.append(shannon_entropy(subdomain))
                    subdomain_lengths.append(len(subdomain))
                    subdomain_vc_ratios.append(vowel_consonant_ratio(subdomain))
                    subdomain_digit_ratios.append(digit_ratio(subdomain))
                    subdomain_unique_char_ratios.append(unique_char_ratio(subdomain))
                    subdomain_longest_labels.append(longest_subdomain_label(subdomain))
                    subdomain_label_counts.append(subdomain_label_count(subdomain))
                else:
                    subdomain_depths.append(0)
                    subdomain_entropies.append(0)
                    subdomain_lengths.append(0)
                    subdomain_vc_ratios.append(0)
                    subdomain_digit_ratios.append(0)
                    subdomain_unique_char_ratios.append(0)
                    subdomain_longest_labels.append(0)
                    subdomain_label_counts.append(0)
                
                # DNS flags
                if dns.tc: dns_flags['tc'] += 1
                if dns.rd: dns_flags['rd'] += 1
                if dns.ad: dns_flags['ad'] += 1
                if dns.cd: dns_flags['cd'] += 1
                
                # EDNS0
                if hasattr(dns, 'ar') and dns.arcount > 0:
                    for rr in dns.ar:
                        if hasattr(rr, 'type') and rr.type == 41:  # OPT
                            edns0_present += 1
                            break

        elif dns.qr == 1 and dns.qdcount > 0:  # Response
            resp_len = len(pkt)
            response_byte_counts.append(resp_len)
            response_lengths.append(resp_len)
            rcode = dns.rcode
            rcode_counts[rcode] += 1
            answers = []
            if dns.ancount > 0:
                for a in dns.an:
                    if hasattr(a, 'type') and a.type in [1, 28, 16, 15, 5, 10, 255]:  # A, AAAA, TXT, MX, CNAME, NULL, ANY
                        try:
                            rdata = a.rdata
                            answers.append(rdata)
                            if hasattr(a, 'ttl'):
                                ttl_values.append(float(a.ttl))
                        except AttributeError:
                            pass
            
            if dns.ra: dns_flags['ra'] += 1
            
            responses[dns_id] = (pkt.time, resp_len, rcode, answers)

    # Match queries with responses
    for dns_id, (q_time, qname, q_len, domain, subdomain, full_qname, qtype) in queries.items():
        if dns_id in responses:
            r_time, r_len, rcode, answers = responses[dns_id]
            rtt = (r_time - q_time) * 1000  # ms
            matched_pairs.append({
                'dns_id': dns_id,
                'q_time': q_time,
                'r_time': r_time,
                'rtt': rtt,
                'q_len': q_len,
                'r_len': r_len,
                'domain': domain,
                'full_qname': full_qname,
                'rcode': rcode,
                'has_answer': len(answers) > 0,
                'qtype': qtype
            })
            if len(answers) > 0 and rcode == 0:
                cache_hits += 1
            else:
                cache_misses += 1
        else:
            cache_misses += 1

    # Compute features
    total_queries = len(queries)
    total_responses = len(responses)
    total_matched = len(matched_pairs)

    # 1. Access Miss Count (AMC)
    amc = cache_misses

    # 2. Access Hit Ratio (AHR)
    ahr = cache_hits / total_queries if total_queries > 0 else 0

    # 3. Cache Hit Ratio (CHR)
    chr_ratio = cache_hits / total_matched if total_matched > 0 else 0

    # 4. Unique Hostnames per Domain
    unique_hostnames_per_domain = {d: len(h) for d, h in domains.items()}
    avg_unique_hostnames = float(np.mean(list(unique_hostnames_per_domain.values()))) if unique_hostnames_per_domain else 0
    max_unique_hostnames = max(unique_hostnames_per_domain.values()) if unique_hostnames_per_domain else 0

    # 5. Query Inter-Arrival Variance
    query_inter_arrival_var = 0
    query_inter_arrival_mean = 0
    query_inter_arrival_std = 0
    query_inter_arrival_median = 0
    if len(query_times) > 1:
        sorted_times = sorted([float(t) for t in query_times])
        inter_arrivals = np.diff(sorted_times)
        inter_arrivals = [float(x) for x in inter_arrivals]
        query_inter_arrival_var = float(np.var(inter_arrivals) * 1000000)
        query_inter_arrival_mean = float(np.mean(inter_arrivals) * 1000)
        query_inter_arrival_std = float(np.std(inter_arrivals) * 1000)
        query_inter_arrival_median = float(np.median(inter_arrivals) * 1000)

    # 6. Response Latency (RTT)
    rtts = [float(p['rtt']) for p in matched_pairs]
    avg_rtt = float(np.mean(rtts)) if rtts else 0
    median_rtt = float(np.median(rtts)) if rtts else 0
    std_rtt = float(np.std(rtts)) if rtts else 0
    min_rtt = float(np.min(rtts)) if rtts else 0
    max_rtt = float(np.max(rtts)) if rtts else 0

    # 7. Request / Response Byte Ratio
    total_req_bytes = sum(query_byte_counts)
    total_resp_bytes = sum(response_byte_counts)
    req_resp_byte_ratio = total_req_bytes / total_resp_bytes if total_resp_bytes > 0 else 0

    # --- Additional Features ---
    
    # Query/Response size statistics
    qlen_mean = float(np.mean(query_lengths)) if query_lengths else 0
    qlen_std = float(np.std(query_lengths)) if query_lengths else 0
    qlen_min = float(np.min(query_lengths)) if query_lengths else 0
    qlen_max = float(np.max(query_lengths)) if query_lengths else 0
    qlen_median = float(np.median(query_lengths)) if query_lengths else 0
    
    rlen_mean = float(np.mean(response_lengths)) if response_lengths else 0
    rlen_std = float(np.std(response_lengths)) if response_lengths else 0
    rlen_min = float(np.min(response_lengths)) if response_lengths else 0
    rlen_max = float(np.max(response_lengths)) if response_lengths else 0
    rlen_median = float(np.median(response_lengths)) if response_lengths else 0

    # Time-based features
    session_duration = float(last_query_time - first_query_time) if first_query_time and last_query_time else 0
    queries_per_second = total_queries / session_duration if session_duration > 0 else 0
    
    # Burstiness - coefficient of variation of inter-arrival times
    burstiness = query_inter_arrival_std / query_inter_arrival_mean if query_inter_arrival_mean > 0 else 0

    # DNS Response codes
    nxdomain_ratio = rcode_counts.get(3, 0) / total_responses if total_responses > 0 else 0  # NXDOMAIN
    servfail_ratio = rcode_counts.get(2, 0) / total_responses if total_responses > 0 else 0  # SERVFAIL
    refused_ratio = rcode_counts.get(5, 0) / total_responses if total_responses > 0 else 0  # REFUSED
    noerror_ratio = rcode_counts.get(0, 0) / total_responses if total_responses > 0 else 0  # NOERROR

    # Query type distribution
    total_qtypes = sum(qtype_counts.values())
    txt_query_ratio = qtype_counts.get(16, 0) / total_qtypes if total_qtypes > 0 else 0  # TXT
    null_query_ratio = qtype_counts.get(10, 0) / total_qtypes if total_qtypes > 0 else 0  # NULL
    cname_query_ratio = qtype_counts.get(5, 0) / total_qtypes if total_qtypes > 0 else 0  # CNAME
    mx_query_ratio = qtype_counts.get(15, 0) / total_qtypes if total_qtypes > 0 else 0  # MX
    a_query_ratio = qtype_counts.get(1, 0) / total_qtypes if total_qtypes > 0 else 0  # A
    aaaa_query_ratio = qtype_counts.get(28, 0) / total_qtypes if total_qtypes > 0 else 0  # AAAA
    any_query_ratio = qtype_counts.get(255, 0) / total_qtypes if total_qtypes > 0 else 0  # ANY

    # TTL statistics
    ttl_mean = float(np.mean(ttl_values)) if ttl_values else 0
    ttl_std = float(np.std(ttl_values)) if ttl_values else 0
    ttl_min = float(np.min(ttl_values)) if ttl_values else 0
    ttl_max = float(np.max(ttl_values)) if ttl_values else 0

    # Unique IPs
    num_unique_src_ips = len(unique_src_ips)
    num_unique_dst_ips = len(unique_dst_ips)

    # DNS flags ratios
    tc_ratio = dns_flags['tc'] / total_queries if total_queries > 0 else 0
    rd_ratio = dns_flags['rd'] / total_queries if total_queries > 0 else 0
    ra_ratio = dns_flags['ra'] / total_responses if total_responses > 0 else 0

    # Subdomain features
    avg_subdomain_depth = float(np.mean(subdomain_depths)) if subdomain_depths else 0
    max_subdomain_depth = float(np.max(subdomain_depths)) if subdomain_depths else 0
    avg_subdomain_entropy = float(np.mean(subdomain_entropies)) if subdomain_entropies else 0
    max_subdomain_entropy = float(np.max(subdomain_entropies)) if subdomain_entropies else 0

    # Domain diversity
    num_unique_domains = len(domains)
    domain_diversity = num_unique_domains / total_queries if total_queries > 0 else 0
    
    # Top domain query ratio
    top_domain_queries = max(domain_query_counts.values()) if domain_query_counts else 0
    top_domain_ratio = top_domain_queries / total_queries if total_queries > 0 else 0

    # Query/Response size ratio stats
    qr_ratios = [float(q_len) / float(r_len) for p in matched_pairs for q_len, r_len in [(p['q_len'], p['r_len'])] if r_len > 0]
    qr_ratio_mean = float(np.mean(qr_ratios)) if qr_ratios else 0
    qr_ratio_std = float(np.std(qr_ratios)) if qr_ratios else 0

    # --- DNS Tunnel Detection Specific Features ---
    
    # Subdomain length statistics
    subdomain_len_mean = float(np.mean(subdomain_lengths)) if subdomain_lengths else 0
    subdomain_len_std = float(np.std(subdomain_lengths)) if subdomain_lengths else 0
    subdomain_len_min = float(np.min(subdomain_lengths)) if subdomain_lengths else 0
    subdomain_len_max = float(np.max(subdomain_lengths)) if subdomain_lengths else 0
    subdomain_len_median = float(np.median(subdomain_lengths)) if subdomain_lengths else 0
    
    # Long subdomain ratio (> 50 chars is suspicious for tunnels)
    long_subdomain_count = sum(1 for l in subdomain_lengths if l > 50)
    long_subdomain_ratio = long_subdomain_count / total_queries if total_queries > 0 else 0
    
    # Very long subdomain ratio (> 100 chars)
    very_long_subdomain_count = sum(1 for l in subdomain_lengths if l > 100)
    very_long_subdomain_ratio = very_long_subdomain_count / total_queries if total_queries > 0 else 0
    
    # High entropy subdomain ratio (> 3.5 bits/char is suspicious)
    high_entropy_count = sum(1 for e in subdomain_entropies if e > 3.5)
    high_entropy_ratio = high_entropy_count / total_queries if total_queries > 0 else 0
    
    # Very high entropy (> 4.0)
    very_high_entropy_count = sum(1 for e in subdomain_entropies if e > 4.0)
    very_high_entropy_ratio = very_high_entropy_count / total_queries if total_queries > 0 else 0
    
    # Subdomain vowel/consonant ratio statistics
    subdomain_vc_mean = float(np.mean(subdomain_vc_ratios)) if subdomain_vc_ratios else 0
    subdomain_vc_std = float(np.std(subdomain_vc_ratios)) if subdomain_vc_ratios else 0
    low_vc_ratio_count = sum(1 for r in subdomain_vc_ratios if r < 0.1 and r > 0)
    low_vc_ratio = low_vc_ratio_count / total_queries if total_queries > 0 else 0
    
    # Subdomain digit ratio statistics
    subdomain_digit_mean = float(np.mean(subdomain_digit_ratios)) if subdomain_digit_ratios else 0
    subdomain_digit_std = float(np.std(subdomain_digit_ratios)) if subdomain_digit_ratios else 0
    high_digit_ratio_count = sum(1 for r in subdomain_digit_ratios if r > 0.3)
    high_digit_ratio = high_digit_ratio_count / total_queries if total_queries > 0 else 0
    
    # Subdomain unique char ratio
    subdomain_unique_char_mean = float(np.mean(subdomain_unique_char_ratios)) if subdomain_unique_char_ratios else 0
    subdomain_unique_char_std = float(np.std(subdomain_unique_char_ratios)) if subdomain_unique_char_ratios else 0
    
    # Longest label in subdomain
    longest_label_max = float(np.max(subdomain_longest_labels)) if subdomain_longest_labels else 0
    longest_label_mean = float(np.mean(subdomain_longest_labels)) if subdomain_longest_labels else 0
    long_label_count = sum(1 for l in subdomain_longest_labels if l > 30)
    long_label_ratio = long_label_count / total_queries if total_queries > 0 else 0
    
    # Subdomain label count
    avg_label_count = float(np.mean(subdomain_label_counts)) if subdomain_label_counts else 0
    max_label_count = float(np.max(subdomain_label_counts)) if subdomain_label_counts else 0
    
    # Unique query name ratio
    unique_qname_ratio = len(unique_qnames) / total_queries if total_queries > 0 else 0
    
    # Unique subdomains per domain
    unique_subdomains_per_domain = {d: len(s) for d, s in domain_subdomains.items()}
    avg_unique_subdomains = float(np.mean(list(unique_subdomains_per_domain.values()))) if unique_subdomains_per_domain else 0
    max_unique_subdomains = max(unique_subdomains_per_domain.values()) if unique_subdomains_per_domain else 0
    
    # Query type diversity (number of different query types used)
    query_type_diversity = len(qtype_counts)
    
    # EDNS0 ratio
    edns0_ratio = edns0_present / total_queries if total_queries > 0 else 0
    
    # Response size anomalies - very small responses (< 100 bytes)
    small_response_count = sum(1 for l in response_lengths if l < 100)
    small_response_ratio = small_response_count / total_responses if total_responses > 0 else 0
    
    # Large response ratio (> 1000 bytes)
    large_response_count = sum(1 for l in response_lengths if l > 1000)
    large_response_ratio = large_response_count / total_responses if total_responses > 0 else 0
    
    # Query regularity - coefficient of variation of inter-arrival times
    query_cv = query_inter_arrival_std / query_inter_arrival_mean if query_inter_arrival_mean > 0 else 0
    
    # Periodicity detection - check for regular intervals
    # Compute autocorrelation at lag 1 for inter-arrival times
    inter_arrival_autocorr = 0
    if len(query_intervals) > 1:
        intervals_arr = np.array(query_intervals)
        if np.std(intervals_arr) > 0:
            inter_arrival_autocorr = float(np.corrcoef(intervals_arr[:-1], intervals_arr[1:])[0, 1])
    
    # NXDOMAIN + NOERROR ratio (tunnels often have specific patterns)
    nxdomain_plus_noerror = nxdomain_ratio + noerror_ratio
    
    # Average queries per domain
    avg_queries_per_domain = total_queries / num_unique_domains if num_unique_domains > 0 else 0
    
    return {
        'file': os.path.basename(pcap_path),
        'label': label,
        'total_queries': total_queries,
        # Original 7 features
        'AMC': amc,
        'AHR': ahr,
        'CHR': chr_ratio,
        'avg_unique_hostnames_per_domain': avg_unique_hostnames,
        'query_inter_arrival_variance': query_inter_arrival_var,
        'avg_rtt_ms': avg_rtt,
        'req_resp_byte_ratio': req_resp_byte_ratio,
        # Temporal
        'queries_per_second': queries_per_second,
        # Response codes
        'nxdomain_ratio': nxdomain_ratio,
        'noerror_ratio': noerror_ratio,
        # Query type ratios (tunnel-specific types)
        'txt_query_ratio': txt_query_ratio,
        'null_query_ratio': null_query_ratio,
        'cname_query_ratio': cname_query_ratio,
        'query_type_diversity': query_type_diversity,
        # Subdomain entropy & length (most discriminative)
        'avg_subdomain_entropy': avg_subdomain_entropy,
        'high_entropy_ratio': high_entropy_ratio,
        'subdomain_len_mean': subdomain_len_mean,
        'subdomain_len_max': subdomain_len_max,
        'long_subdomain_ratio': long_subdomain_ratio,
        'longest_label_max': longest_label_max,
        # Subdomain character patterns
        'low_vc_ratio': low_vc_ratio,
        'high_digit_ratio': high_digit_ratio,
        # Domain diversity
        'num_unique_domains': num_unique_domains,
        'avg_unique_subdomains_per_domain': avg_unique_subdomains,
        'avg_queries_per_domain': avg_queries_per_domain,
        'unique_qname_ratio': unique_qname_ratio,
        # Response anomalies
        'small_response_ratio': small_response_ratio,
        # Packet size
        'qlen_mean': qlen_mean,
        'rlen_mean': rlen_mean,
        # DNS flags
        'edns0_ratio': edns0_ratio,
        # TTL
        'ttl_mean': ttl_mean
    }


def main():
    dataset_root = 'DNS-Tunnel-Datasets-main'
    results = []

    # Process tunnel files
    tunnel_dir = os.path.join(dataset_root, 'tunnel')
    tunnel_files = []
    for root, dirs, files in os.walk(tunnel_dir):
        for f in files:
            if f.endswith('.pcap') or f.endswith('.pcapng'):
                tunnel_files.append(os.path.join(root, f))

    print(f"Found {len(tunnel_files)} tunnel files")
    for pcap_path in tunnel_files:
        print(f"Processing tunnel: {pcap_path}")
        features = process_pcap_file(pcap_path, 'tunnel')
        if features:
            results.append(features)

    # Process normal files
    normal_dir = os.path.join(dataset_root, 'normal')
    normal_files = []
    for root, dirs, files in os.walk(normal_dir):
        for f in files:
            if f.endswith('.pcap') or f.endswith('.pcapng'):
                normal_files.append(os.path.join(root, f))

    print(f"Found {len(normal_files)} normal files")
    for pcap_path in normal_files:
        print(f"Processing normal: {pcap_path}")
        features = process_pcap_file(pcap_path, 'normal')
        if features:
            results.append(features)

    # Create DataFrame and save to CSV
    df = pd.DataFrame(results)
    output_file = 'dns_tunnel_features.csv'
    df.to_csv(output_file, index=False)
    print(f"\nSaved {len(results)} samples to {output_file}")
    print(f"Columns: {list(df.columns)}")
    print(f"\nLabel distribution:\n{df['label'].value_counts()}")


if __name__ == '__main__':
    main()