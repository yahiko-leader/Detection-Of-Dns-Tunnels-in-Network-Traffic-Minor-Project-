#!/usr/bin/env python3
"""
Fast DNS feature extraction using tshark.
"""

import os
import re
import math
import csv
import subprocess
from collections import Counter

def shannon_entropy(data):
    if not data: return 0.0
    counter = Counter(data)
    length = len(data)
    return -sum((c/length)*math.log2(c/length) for c in counter.values())

def extract_features(domain):
    if not domain: return {}
    domain = domain.lower().rstrip('.')
    labels = domain.split('.')
    
    total = len(domain)
    alpha = sum(c.isalpha() for c in domain)
    numeric = sum(c.isdigit() for c in domain)
    consonant = sum(1 for c in domain if c.isalpha() and c not in 'aeiou')
    
    meaningful = ['com','net','org','edu','gov','mil','io','co','www','mail','ftp','smtp','pop','imap','dns','ns','mx','txt','srv','cname','a','aaaa','ptr','soa']
    meaningful_count = sum(1 for p in meaningful if p in domain)
    
    return {
        'domain_entropy': round(shannon_entropy(domain), 4),
        'fqdn_length': len(domain),
        'subdomain_length': len(labels[0]) if labels else 0,
        'label_count': len(labels),
        'max_label_length': max(len(l) for l in labels) if labels else 0,
        'numeric_ratio': round(numeric/total, 4) if total else 0,
        'consonant_ratio': round(consonant/total, 4) if total else 0,
        'alpha_ratio': round(alpha/total, 4) if total else 0,
        'meaningful_substring_ratio': round(meaningful_count/len(meaningful), 4)
    }

def pkt_bin(l):
    if l <= 64: return '0-64'
    if l <= 128: return '65-128'
    if l <= 256: return '129-256'
    if l <= 512: return '257-512'
    if l <= 1024: return '513-1024'
    if l <= 1500: return '1025-1500'
    return '1500+'

rr_names = {1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',33:'SRV',255:'ANY'}

def get_label(path):
    pl = path.lower()
    if 'normal' in pl: return 'normal'
    if any(x in pl for x in ['tunnel','unknowntunnel','crossendpoint','wildcard']): return 'tunnel'
    return 'unknown'

def process_with_tshark(pcap_path, label, limit=2000):
    """Use tshark to extract DNS queries and responses."""
    rows = []
    
    # tshark command to extract DNS fields
    cmd = [
        'tshark', '-r', pcap_path,
        '-Y', 'dns',
        '-T', 'fields',
        '-e', 'dns.qry.name',
        '-e', 'dns.qry.type',
        '-e', 'dns.resp.name',
        '-e', 'dns.resp.type',
        '-e', 'frame.len',
        '-c', str(limit)
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        lines = result.stdout.strip().split('\n')
        
        for line in lines:
            if not line.strip():
                continue
            parts = line.split('\t')
            if len(parts) < 5:
                continue
            
            qname, qtype, rname, rtype, framelen = parts[0], parts[1], parts[2], parts[3], parts[4]
            
            try:
                plen = int(framelen)
            except:
                plen = 0
            
            pbin = pkt_bin(plen)
            
            # Process query
            if qname and qname != '':
                qtype_int = int(qtype) if qtype.isdigit() else 0
                f = extract_features(qname)
                f.update({
                    'rr_type': qtype_int,
                    'rr_type_name': rr_names.get(qtype_int, f'TYPE{qtype_int}'),
                    'packet_length': plen,
                    'packet_length_bin': pbin,
                    'label': label,
                    'source_file': os.path.basename(pcap_path),
                    'domain': qname
                })
                rows.append(f)
            
            # Process response
            if rname and rname != '':
                rtype_int = int(rtype) if rtype.isdigit() else 0
                f = extract_features(rname)
                f.update({
                    'rr_type': rtype_int,
                    'rr_type_name': rr_names.get(rtype_int, f'TYPE{rtype_int}'),
                    'packet_length': plen,
                    'packet_length_bin': pbin,
                    'label': label,
                    'source_file': os.path.basename(pcap_path),
                    'domain': rname
                })
                rows.append(f)
                
    except subprocess.TimeoutExpired:
        print(f"  Timeout processing {pcap_path}")
    except Exception as e:
        print(f"  Error: {e}")
    
    return rows

def main():
    base = '/Users/Yahiko_Kun/Desktop/untitled folder 2/DNS-Tunnel-Datasets-main'
    out = '/Users/Yahiko_Kun/Desktop/untitled folder 2/dns_features.csv'
    
    files = []
    for r,_,fs in os.walk(base):
        for f in fs:
            if f.endswith('.pcap'):
                files.append((os.path.join(r,f), get_label(os.path.join(r,f))))
    
    print(f"Total files: {len(files)}")
    all_rows = []
    
    for i,(p,l) in enumerate(files):
        print(f"[{i+1}/{len(files)}] {os.path.basename(p)} ({l})")
        rows = process_with_tshark(p, l, limit=1000)
        all_rows.extend(rows)
        print(f"  -> {len(rows)} records")
    
    if not all_rows:
        print("No DNS records!")
        return
    
    fields = ['source_file','label','domain','domain_entropy','fqdn_length','subdomain_length',
              'label_count','max_label_length','numeric_ratio','consonant_ratio','alpha_ratio',
              'rr_type','rr_type_name','packet_length','packet_length_bin','meaningful_substring_ratio']
    
    with open(out,'w',newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(all_rows)
    
    print(f"\nDone! {len(all_rows)} records -> {out}")
    print("Labels:", dict(Counter(r['label'] for r in all_rows)))
    print("RR Types:", dict(Counter(r['rr_type_name'] for r in all_rows)))

if __name__ == '__main__':
    main()