#!/usr/bin/env python3
"""
Extract DNS features from pcap files for DNS tunneling detection.
Features:
1. Domain Shannon Entropy
2. FQDN & Subdomain Length
3. Label Count & Max Label Length
4. Numeric & Consonant Ratio
5. Resource Record (RR) Type
6. Discrete Packet Length Bins
7. Meaningful Substring Ratio
"""

import os
import re
import math
import csv
from collections import Counter
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP, UDP, TCP

def shannon_entropy(data):
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length) for count in counter.values())
    return entropy

def extract_domain_features(domain):
    """Extract features from a domain name."""
    if not domain:
        return {}
    
    domain = domain.lower().rstrip('.')
    
    features = {}
    
    # 1. Domain Shannon Entropy
    features['domain_entropy'] = shannon_entropy(domain)
    
    # 2. FQDN & Subdomain Length
    features['fqdn_length'] = len(domain)
    labels = domain.split('.')
    features['subdomain_length'] = len(labels[0]) if labels else 0
    
    # 3. Label Count & Max Label Length
    features['label_count'] = len(labels)
    features['max_label_length'] = max(len(label) for label in labels) if labels else 0
    
    # 4. Numeric & Consonant Ratio
    alpha_chars = sum(c.isalpha() for c in domain)
    numeric_chars = sum(c.isdigit() for c in domain)
    consonant_chars = sum(1 for c in domain if c.isalpha() and c not in 'aeiou')
    total_chars = len(domain)
    
    features['numeric_ratio'] = numeric_chars / total_chars if total_chars > 0 else 0
    features['consonant_ratio'] = consonant_chars / total_chars if total_chars > 0 else 0
    features['alpha_ratio'] = alpha_chars / total_chars if total_chars > 0 else 0
    
    # 7. Meaningful Substring Ratio (common English words/patterns)
    meaningful_patterns = ['com', 'net', 'org', 'edu', 'gov', 'mil', 'io', 'co', 'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'dns', 'ns', 'mx', 'txt', 'srv', 'cname', 'a', 'aaaa', 'ptr', 'soa', 'ns']
    meaningful_count = sum(1 for pattern in meaningful_patterns if pattern in domain)
    features['meaningful_substring_ratio'] = meaningful_count / len(meaningful_patterns)
    
    return features

def packet_length_bin(pkt_len):
    """Categorize packet length into bins."""
    if pkt_len <= 64:
        return '0-64'
    elif pkt_len <= 128:
        return '65-128'
    elif pkt_len <= 256:
        return '129-256'
    elif pkt_len <= 512:
        return '257-512'
    elif pkt_len <= 1024:
        return '513-1024'
    elif pkt_len <= 1500:
        return '1025-1500'
    else:
        return '1500+'

def process_pcap(pcap_path, label, max_packets=5000):
    """Process a single pcap file and extract features."""
    rows = []
    
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"Error reading {pcap_path}: {e}")
        return rows
    
    dns_count = 0
    for pkt in packets:
        if DNS not in pkt:
            continue
        dns_count += 1
        if dns_count > max_packets:
            break
            
        dns = pkt[DNS]
        
        # Process questions
        if dns.qdcount > 0 and dns.qd:
            for i in range(dns.qdcount):
                q = dns.qd[i] if hasattr(dns.qd, '__getitem__') else dns.qd
                if hasattr(q, 'qname'):
                    domain = q.qname.decode('utf-8', errors='ignore') if isinstance(q.qname, bytes) else str(q.qname)
                    qtype = q.qtype if hasattr(q, 'qtype') else 0
                    
                    features = extract_domain_features(domain)
                    features['rr_type'] = qtype
                    features['rr_type_name'] = get_rr_type_name(qtype)
                    features['packet_length'] = len(pkt)
                    features['packet_length_bin'] = packet_length_bin(len(pkt))
                    features['label'] = label
                    features['source_file'] = os.path.basename(pcap_path)
                    features['domain'] = domain
                    rows.append(features)
        
        # Process answers
        if dns.ancount > 0 and dns.an:
            for i in range(dns.ancount):
                rr = dns.an[i] if hasattr(dns.an, '__getitem__') else dns.an
                if hasattr(rr, 'rrname'):
                    domain = rr.rrname.decode('utf-8', errors='ignore') if isinstance(rr.rrname, bytes) else str(rr.rrname)
                    rtype = rr.type if hasattr(rr, 'type') else 0
                    
                    features = extract_domain_features(domain)
                    features['rr_type'] = rtype
                    features['rr_type_name'] = get_rr_type_name(rtype)
                    features['packet_length'] = len(pkt)
                    features['packet_length_bin'] = packet_length_bin(len(pkt))
                    features['label'] = label
                    features['source_file'] = os.path.basename(pcap_path)
                    features['domain'] = domain
                    rows.append(features)
    
    return rows

def get_rr_type_name(rtype):
    """Get RR type name from numeric code."""
    rr_types = {
        1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 
        15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 255: 'ANY'
    }
    return rr_types.get(rtype, f'TYPE{rtype}')

def get_label_from_path(path):
    """Determine label from file path."""
    path_lower = path.lower()
    if 'normal' in path_lower:
        return 'normal'
    elif 'tunnel' in path_lower or 'unknowntunnel' in path_lower or 'crossendpoint' in path_lower or 'wildcard' in path_lower:
        return 'tunnel'
    return 'unknown'

def main():
    base_dir = '/Users/Yahiko_Kun/Desktop/untitled folder 2/DNS-Tunnel-Datasets-main'
    output_csv = '/Users/Yahiko_Kun/Desktop/untitled folder 2/dns_features.csv'
    
    all_rows = []
    
    # Collect all pcap files first
    pcap_files = []
    for root, dirs, files in os.walk(base_dir):
        for file in files:
            if file.endswith('.pcap'):
                pcap_path = os.path.join(root, file)
                label = get_label_from_path(pcap_path)
                pcap_files.append((pcap_path, label))
    
    print(f"Found {len(pcap_files)} pcap files to process")
    
    # Process each file
    for i, (pcap_path, label) in enumerate(pcap_files):
        print(f"[{i+1}/{len(pcap_files)}] Processing: {os.path.basename(pcap_path)} (label: {label})")
        rows = process_pcap(pcap_path, label, max_packets=3000)
        all_rows.extend(rows)
        print(f"  Extracted {len(rows)} DNS records")
    
    if not all_rows:
        print("No DNS records found!")
        return
    
    # Write to CSV
    fieldnames = [
        'source_file', 'label', 'domain', 'domain_entropy', 
        'fqdn_length', 'subdomain_length', 'label_count', 'max_label_length',
        'numeric_ratio', 'consonant_ratio', 'alpha_ratio',
        'rr_type', 'rr_type_name', 'packet_length', 'packet_length_bin',
        'meaningful_substring_ratio'
    ]
    
    with open(output_csv, 'w', newline='') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)
    
    print(f"\nDone! Extracted {len(all_rows)} DNS records to {output_csv}")
    
    # Print summary
    label_counts = Counter(row['label'] for row in all_rows)
    print(f"Label distribution: {dict(label_counts)}")
    
    rr_counts = Counter(row['rr_type_name'] for row in all_rows)
    print(f"RR Type distribution: {dict(rr_counts)}")

if __name__ == '__main__':
    main()