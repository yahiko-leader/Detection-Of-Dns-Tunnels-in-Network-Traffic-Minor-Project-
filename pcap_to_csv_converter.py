#!/usr/bin/env python3
"""
PCAP to CSV Converter for DNS Tunneling Detection
Extracts DNS features from PCAP files and labels them for ML classification.
"""

import os
import sys
import pandas as pd
import numpy as np
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP, UDP, TCP
import warnings
warnings.filterwarnings('ignore')

# ============================================================
# CONFIGURATION - Update these paths as needed
# ============================================================
DATASET_ROOT = '/Volumes/yahiko/Minor Project (DNS Tunneling )/DNS-Tunnel-Datasets-main'

# Folder to label mapping (0 = Benign/Normal, 1 = Tunneling)
FOLDER_LABELS = {
    'crossEndPoint': 0,        # Benign
    'normal': 0,               # Benign
    'tunnel': 1,               # Tunneling
    'unkownTunnel': 1,         # Tunneling (note: folder name has typo 'unkown')
    'wildcard': 1,             # Tunneling
}

# Output settings
OUTPUT_CSV = '/Volumes/yahiko/Minor Project (DNS Tunneling )/Projet-Work /dns_tunneling_dataset.csv'
MAX_PACKETS_PER_FILE = None  # Set to int to limit packets per file for testing
# ============================================================
# DNS FEATURE EXTRACTION
# ============================================================

def calculate_entropy(string):
    """Calculate Shannon entropy of a string."""
    if not string:
        return 0
    prob = [float(string.count(c)) / len(string) for c in set(string)]
    entropy = -sum(p * np.log2(p) for p in prob)
    return entropy


def extract_dns_features(packet):
    """Extract DNS-specific features from a packet."""
    features = {}
    
    # Basic packet info
    features['packet_length'] = len(packet)
    features['timestamp'] = float(packet.time) if hasattr(packet, 'time') else 0
    
    # IP layer features
    if IP in packet:
        ip_layer = packet[IP]
        features['ip_src'] = ip_layer.src
        features['ip_dst'] = ip_layer.dst
        features['ip_ttl'] = ip_layer.ttl
        features['ip_len'] = ip_layer.len
        features['ip_flags'] = ip_layer.flags
        features['ip_proto'] = ip_layer.proto
    else:
        features['ip_src'] = ''
        features['ip_dst'] = ''
        features['ip_ttl'] = 0
        features['ip_len'] = 0
        features['ip_flags'] = 0
        features['ip_proto'] = 0
    
    # Transport layer features
    if UDP in packet:
        udp_layer = packet[UDP]
        features['sport'] = udp_layer.sport
        features['dport'] = udp_layer.dport
        features['transport'] = 'UDP'
    elif TCP in packet:
        tcp_layer = packet[TCP]
        features['sport'] = tcp_layer.sport
        features['dport'] = tcp_layer.dport
        features['transport'] = 'TCP'
    else:
        features['sport'] = 0
        features['dport'] = 0
        features['transport'] = 'OTHER'
    
    # DNS layer features
    if DNS in packet:
        dns = packet[DNS]
        features['dns_id'] = dns.id
        features['dns_qr'] = dns.qr  # 0=query, 1=response
        features['dns_opcode'] = dns.opcode
        features['dns_rcode'] = dns.rcode
        features['dns_aa'] = dns.aa
        features['dns_tc'] = dns.tc
        features['dns_rd'] = dns.rd
        features['dns_ra'] = dns.ra
        features['dns_z'] = dns.z
        features['dns_qdcount'] = dns.qdcount
        features['dns_ancount'] = dns.ancount
        features['dns_nscount'] = dns.nscount
        features['dns_arcount'] = dns.arcount
# Query features
        if dns.qdcount > 0 and DNSQR in packet:
            qd = packet[DNSQR]
            qname = qd.qname.decode('utf-8', errors='ignore') if isinstance(qd.qname, bytes) else str(qd.qname)
            features['query_name'] = qname.rstrip('.')
            features['query_type'] = qd.qtype
            features['query_class'] = qd.qclass
            
            # Query name analysis (important for tunneling detection)
            features['query_name_length'] = len(features['query_name'])
            features['query_subdomain_count'] = features['query_name'].count('.')
            features['query_entropy'] = calculate_entropy(features['query_name'])
            features['query_has_digits'] = any(c.isdigit() for c in features['query_name'])
            features['query_max_label_length'] = max([len(label) for label in features['query_name'].split('.')]) if features['query_name'] else 0
            features['query_avg_label_length'] = np.mean([len(label) for label in features['query_name'].split('.')]) if features['query_name'] else 0
        else:
            features['query_name'] = ''
            features['query_type'] = 0
            features['query_class'] = 0
            features['query_name_length'] = 0
            features['query_subdomain_count'] = 0
            features['query_entropy'] = 0
            features['query_has_digits'] = 0
            features['query_max_label_length'] = 0
# Response features
        if dns.ancount > 0 and DNSRR in packet:
            answers = []
            for i in range(dns.ancount):
                rr = dns.an[i] if hasattr(dns.an, '__getitem__') else dns.an
                if hasattr(rr, 'rdata'):
                    answers.append(str(rr.rdata))
            features['answer_count'] = len(answers)
            features['answers'] = ';'.join(answers) if answers else ''
            
            # Response analysis
            if answers:
                features['answer_entropy'] = calculate_entropy(''.join(answers))
                features['answer_total_length'] = sum(len(a) for a in answers)
            else:
                features['answer_entropy'] = 0
                features['answer_total_length'] = 0
        else:
            features['answer_count'] = 0
            features['answers'] = ''
            features['answer_entropy'] = 0
            features['answer_total_length'] = 0
    else:
        # Non-DNS packet
        features['dns_id'] = 0
        features['dns_qr'] = -1
        features['dns_opcode'] = 0
        features['dns_rcode'] = 0
        features['dns_aa'] = 0
        features['dns_tc'] = 0
        features['dns_rd'] = 0
        features['dns_ra'] = 0
        features['dns_z'] = 0
        features['dns_qdcount'] = 0
        features['dns_ancount'] = 0
        features['dns_nscount'] = 0
        features['dns_arcount'] = 0
        features['query_name'] = ''
        features['query_type'] = 0
        features['query_class'] = 0
        features['query_name_length'] = 0
        features['query_subdomain_count'] = 0
        features['query_entropy'] = 0
        features['query_has_digits'] = 0
        features['query_max_label_length'] = 0
        features['query_avg_label_length'] = 0
        features['answer_count'] = 0
        features['answers'] = ''
        features['answer_entropy'] = 0
        features['answer_total_length'] = 0
    
    return features


def process_pcap_file(pcap_path, label, folder_name, filename):
    """Process a single PCAP file and extract DNS features."""
    records = []
    
    try:
        packets = rdpcap(pcap_path)
        
        if MAX_PACKETS_PER_FILE:
            packets = packets[:MAX_PACKETS_PER_FILE]
        
        for i, packet in enumerate(packets):
            # Only process DNS packets
            if DNS not in packet:
                continue
            
            features = extract_dns_features(packet)
            features['label'] = label
            features['folder'] = folder_name
            features['filename'] = filename
            features['packet_index'] = i
            
            records.append(features)
            
    except Exception as e:
        print(f"Error processing {pcap_path}: {e}")
    
    return records


def find_pcap_files(root_dir):
    """Find all PCAP files in the dataset directory structure."""
    pcap_files = []
    
    for folder_name, label in FOLDER_LABELS.items():
        folder_path = os.path.join(root_dir, folder_name)
        
        if not os.path.exists(folder_path):
            print(f"Warning: Folder not found: {folder_path}")
            continue
        
        # Walk through subdirectories
        for root, dirs, files in os.walk(folder_path):
            for file in files:
                if file.endswith('.pcap') and not file.startswith('._'):
                    full_path = os.path.join(root, file)
                    pcap_files.append({
                        'path': full_path,
                        'label': label,
                        'folder': folder_name,
                        'filename': file
                    })
    
    return pcap_files


def main():
    print("=" * 60)
    print("DNS Tunneling Dataset - PCAP to CSV Converter")
    print("=" * 60)
    
    # Find all PCAP files
    print(f"\nScanning dataset at: {DATASET_ROOT}")
    pcap_files = find_pcap_files(DATASET_ROOT)
    
    if not pcap_files:
        print("No PCAP files found!")
        return
    
    print(f"Found {len(pcap_files)} PCAP files")
    
    # Count by label
    benign_count = sum(1 for f in pcap_files if f['label'] == 0)
    tunnel_count = sum(1 for f in pcap_files if f['label'] == 1)
    print(f"  Benign (label=0): {benign_count} files")
    print(f"  Tunneling (label=1): {tunnel_count} files")
    
    # Process each file
    all_records = []
    
    for i, file_info in enumerate(pcap_files):
        print(f"\n[{i+1}/{len(pcap_files)}] Processing: {file_info['folder']}/{file_info['filename']}")
        records = process_pcap_file(
            file_info['path'],
            file_info['label'],
            file_info['folder'],
            file_info['filename']
        )
        all_records.extend(records)
        print(f"  Extracted {len(records)} DNS packets")
    
    if not all_records:
        print("\nNo DNS packets found in any PCAP file!")
        return
    
    # Create DataFrame
    print(f"\nTotal DNS packets extracted: {len(all_records)}")
    df = pd.DataFrame(all_records)
    
    # Reorder columns for better readability
    cols = ['label', 'folder', 'filename', 'packet_index', 'timestamp'] + \
           [c for c in df.columns if c not in ['label', 'folder', 'filename', 'packet_index', 'timestamp']]
    df = df[cols]
    
    # Save to CSV
    print(f"\nSaving to: {OUTPUT_CSV}")
    df.to_csv(OUTPUT_CSV, index=False)
    print(f"Done! CSV saved with {len(df)} rows and {len(df.columns)} columns")
    
    # Print summary statistics
    print("\n" + "=" * 60)
    print("DATASET SUMMARY")
    print("=" * 60)
    print(f"Total samples: {len(df)}")
    print(f"Benign (0): {len(df[df['label'] == 0])}")
    print(f"Tunneling (1): {len(df[df['label'] == 1])}")
    print(f"\nFeatures extracted: {len(df.columns)}")
    print(f"\nFeature columns:")
    for col in df.columns:
        print(f"  - {col}")


if __name__ == '__main__':
    main()