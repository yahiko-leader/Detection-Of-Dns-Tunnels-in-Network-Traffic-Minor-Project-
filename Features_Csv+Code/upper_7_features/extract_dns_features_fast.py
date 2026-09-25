#!/usr/bin/env python3
"""
Fast DNS feature extraction from pcap files.
"""

import os
import re
import math
import csv
from collections import Counter
from scapy.all import rdpcap, DNS

def shannon_entropy(data):
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counter.values())

def extract_features(domain):
    if not domain:
        return {}
    domain = domain.lower().rstrip('.')
    labels = domain.split('.')
    
    total = len(domain)
    alpha = sum(c.isalpha() for c in domain)
    numeric = sum(c.isdigit() for c in domain)
    consonant = sum(1 for c in domain if c.isalpha() and c not in 'aeiou')
    
    meaningful = ['com','net','org','edu','gov','mil','io','co','www','mail','ftp','smtp','pop','imap','dns','ns','mx','txt','srv','cname','a','aaaa','ptr','soa']
    meaningful_count = sum(1 for p in meaningful if p in domain)
    
    return {
        'domain_entropy': shannon_entropy(domain),
        'fqdn_length': len(domain),
        'subdomain_length': len(labels[0]) if labels else 0,
        'label_count': len(labels),
        'max_label_length': max(len(l) for l in labels) if labels else 0,
        'numeric_ratio': numeric/total if total else 0,
        'consonant_ratio': consonant/total if total else 0,
        'alpha_ratio': alpha/total if total else 0,
        'meaningful_substring_ratio': meaningful_count/len(meaningful)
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

def process(pcap_path, label, limit=1000):
    rows = []
    try:
        pkts = rdpcap(pcap_path)
    except Exception as e:
        print(f"  Error: {e}")
        return rows
    
    dns_cnt = 0
    for pkt in pkts:
        if DNS not in pkt:
            continue
        dns_cnt += 1
        if dns_cnt > limit:
            break
        dns = pkt[DNS]
        plen = len(pkt)
        pbin = pkt_bin(plen)
        
        # Questions
        if dns.qdcount and dns.qd:
            qd = dns.qd if isinstance(dns.qd, list) else [dns.qd]
            for q in qd:
                if hasattr(q, 'qname'):
                    dom = q.qname.decode('utf-8','ignore') if isinstance(q.qname,bytes) else str(q.qname)
                    qtype = getattr(q,'qtype',0)
                    f = extract_features(dom)
                    f.update({'rr_type':qtype,'rr_type_name':rr_names.get(qtype,f'TYPE{qtype}'),
                              'packet_length':plen,'packet_length_bin':pbin,'label':label,
                              'source_file':os.path.basename(pcap_path),'domain':dom})
                    rows.append(f)
        
        # Answers
        if dns.ancount and dns.an:
            an = dns.an if isinstance(dns.an, list) else [dns.an]
            for r in an:
                if hasattr(r, 'rrname'):
                    dom = r.rrname.decode('utf-8','ignore') if isinstance(r.rrname,bytes) else str(r.rrname)
                    rtype = getattr(r,'type',0)
                    f = extract_features(dom)
                    f.update({'rr_type':rtype,'rr_type_name':rr_names.get(rtype,f'TYPE{rtype}'),
                              'packet_length':plen,'packet_length_bin':pbin,'label':label,
                              'source_file':os.path.basename(pcap_path),'domain':dom})
                    rows.append(f)
    return rows

def get_label(path):
    pl = path.lower()
    if 'normal' in pl: return 'normal'
    if any(x in pl for x in ['tunnel','unknowntunnel','crossendpoint','wildcard']): return 'tunnel'
    return 'unknown'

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
        rows = process(p, l, limit=500)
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
    print("Labels:", Counter(r['label'] for r in all_rows))
    print("RR Types:", Counter(r['rr_type_name'] for r in all_rows))

if __name__ == '__main__':
    main()