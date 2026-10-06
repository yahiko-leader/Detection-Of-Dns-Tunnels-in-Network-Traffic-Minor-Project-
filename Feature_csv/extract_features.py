#!/usr/bin/env python3
"""
DNS Tunnel Detection Feature Extraction from PCAP files
Extracts features for ML model training
"""

import os
import math
import re
import pandas as pd
import numpy as np
from collections import defaultdict, Counter
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP, UDP, TCP
import warnings
warnings.filterwarnings('ignore')


class DNSPacketAnalyzer:
    def __init__(self):
        self.vowels = set('aeiouAEIOU')
        self.meaningful_words = self._load_meaningful_words()
        
    def _load_meaningful_words(self):
        """Load common meaningful words/substrings for ratio calculation"""
        common_words = {
            'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'dns', 'ns', 'mx', 'cname',
            'com', 'net', 'org', 'edu', 'gov', 'mil', 'io', 'co', 'ai', 'dev',
            'google', 'facebook', 'amazon', 'microsoft', 'apple', 'github', 'cloudflare',
            'akamai', 'fastly', 'cdn', 'static', 'assets', 'media', 'img', 'images',
            'api', 'app', 'blog', 'shop', 'store', 'news', 'support', 'help',
            'docs', 'dev', 'test', 'staging', 'prod', 'production', 'admin', 'portal',
            'login', 'signin', 'signup', 'register', 'account', 'user', 'profile',
            'search', 'mail', 'email', 'calendar', 'drive', 'maps', 'youtube',
            'twitter', 'linkedin', 'instagram', 'whatsapp', 'telegram', 'slack',
            'zoom', 'teams', 'meet', 'hangouts', 'skype', 'discord', 'reddit',
            'wikipedia', 'stackoverflow', 'github', 'gitlab', 'bitbucket', 'npm',
            'docker', 'kubernetes', 'aws', 'azure', 'gcp', 'cloud', 'server',
            'database', 'sql', 'mysql', 'postgres', 'mongo', 'redis', 'elastic',
            'kibana', 'grafana', 'prometheus', 'jenkins', 'gitlab', 'jira',
            'confluence', 'sharepoint', 'office', 'outlook', 'onedrive', 'teams',
            'adobe', 'salesforce', 'servicenow', 'workday', 'successfactors',
            'oracle', 'sap', 'ibm', 'cisco', 'vmware', 'dell', 'hp', 'lenovo',
            'intel', 'amd', 'nvidia', 'qualcomm', 'broadcom', 'micron', 'samsung',
            'apple', 'microsoft', 'google', 'amazon', 'meta', 'tesla', 'nvidia',
            'netflix', 'spotify', 'uber', 'airbnb', 'stripe', 'square', 'paypal',
            'coinbase', 'robinhood', 'square', 'plaid', 'wise', 'revolut',
            'shopify', 'square', 'twilio', 'sendgrid', 'mailgun', 'postmark',
            'cloudflare', 'fastly', 'akamai', 'aws', 'azure', 'gcp', 'digitalocean',
            'linode', 'vultr', 'hetzner', 'scaleway', 'ovh', 'rackspace',
            'github', 'gitlab', 'bitbucket', 'sourceforge', 'launchpad',
            'npm', 'yarn', 'pypi', 'rubygems', 'maven', 'gradle', 'nuget',
            'docker', 'kubernetes', 'helm', 'terraform', 'ansible', 'puppet',
            'chef', 'saltstack', 'vagrant', 'packer', 'jenkins', 'travis',
            'circleci', 'gitlab', 'github', 'bitbucket', 'drone', 'buildkite',
            'prometheus', 'grafana', 'kibana', 'elk', 'splunk', 'datadog',
            'newrelic', 'appdynamics', 'dynatrace', 'instana', 'honeycomb',
            'jaeger', 'zipkin', 'opentelemetry', 'otel', 'tempo', 'loki',
            'cortex', 'thanos', 'victoriametrics', 'mimir', 'pyroscope'
        }
        return common_words

    def shannon_entropy(self, data: str) -> float:
        """Calculate Shannon entropy of a string"""
        if not data:
            return 0.0
        freq = Counter(data)
        length = len(data)
        entropy = -sum((count/length) * math.log2(count/length) for count in freq.values())
        return entropy

    def consonant_ratio(self, data: str) -> float:
        """Calculate consonant to total character ratio"""
        if not data:
            return 0.0
        letters = [c for c in data if c.isalpha()]
        if not letters:
            return 0.0
        consonants = sum(1 for c in letters if c not in self.vowels)
        return consonants / len(letters)

    def meaningful_substring_ratio(self, domain: str) -> float:
        """Calculate ratio of meaningful substrings in domain"""
        if not domain:
            return 0.0
        labels = domain.lower().split('.')
        meaningful_count = 0
        total_labels = len(labels)
        
        for label in labels:
            if label in self.meaningful_words:
                meaningful_count += 1
            else:
                for word in self.meaningful_words:
                    if word in label and len(word) > 2:
                        meaningful_count += 1
                        break
        
        return meaningful_count / total_labels if total_labels > 0 else 0.0

    def label_count(self, domain: str) -> int:
        """Count number of labels in domain"""
        if not domain:
            return 0
        return len(domain.strip('.').split('.'))

    def fqdn_length(self, domain: str) -> int:
        """Return FQDN length"""
        return len(domain) if domain else 0

    def subdomain_length(self, domain: str) -> int:
        """Return subdomain length (excluding TLD and main domain)"""
        if not domain:
            return 0
        labels = domain.strip('.').split('.')
        if len(labels) <= 2:
            return 0
        return len('.'.join(labels[:-2]))

    def extract_rr_type(self, dns_layer) -> int:
        """Extract RR type from DNS layer"""
        if dns_layer.qd:
            return dns_layer.qd.qtype
        return 0

    def process_pcap(self, pcap_path: str, label: str) -> list:
        """Process a single pcap file and extract features per flow"""
        packets = rdpcap(pcap_path)
        
        flows = defaultdict(lambda: {
            'queries': [],
            'responses': [],
            'query_times': [],
            'response_times': [],
            'query_lengths': [],
            'response_lengths': [],
            'domains': set(),
            'rr_types': [],
            'src_ips': set(),
            'dst_ips': set(),
        })
        
        for pkt in packets:
            if not pkt.haslayer(DNS):
                continue
                
            dns = pkt[DNS]
            if not dns.qd:
                continue
            
            try:
                qname = dns.qd.qname.decode('utf-8', errors='ignore').strip('.')
            except:
                qname = str(dns.qd.qname).strip('.')
            
            if not qname:
                continue
                
            src_ip = pkt[IP].src if pkt.haslayer(IP) else 'unknown'
            dst_ip = pkt[IP].dst if pkt.haslayer(IP) else 'unknown'
            sport = pkt[UDP].sport if pkt.haslayer(UDP) else (pkt[TCP].sport if pkt.haslayer(TCP) else 0)
            dport = pkt[UDP].dport if pkt.haslayer(UDP) else (pkt[TCP].dport if pkt.haslayer(TCP) else 0)
            
            flow_key = (src_ip, dst_ip, sport, dport, qname)
            
            if dns.qr == 0:  # Query
                flows[flow_key]['queries'].append(pkt)
                flows[flow_key]['query_times'].append(float(pkt.time))
                flows[flow_key]['query_lengths'].append(len(pkt))
                flows[flow_key]['domains'].add(qname)
                flows[flow_key]['rr_types'].append(dns.qd.qtype)
                flows[flow_key]['src_ips'].add(src_ip)
                flows[flow_key]['dst_ips'].add(dst_ip)
            else:  # Response
                flows[flow_key]['responses'].append(pkt)
                flows[flow_key]['response_times'].append(float(pkt.time))
                flows[flow_key]['response_lengths'].append(len(pkt))
        
        records = []
        for flow_key, flow_data in flows.items():
            if not flow_data['queries']:
                continue
                
            domain = list(flow_data['domains'])[0] if flow_data['domains'] else ''
            
            record = self._compute_features(flow_data, domain, label, pcap_path)
            records.append(record)
            
        return records

    def _compute_features(self, flow_data: dict, domain: str, label: str, pcap_path: str) -> dict:
        """Compute all features for a flow"""
        query_times = sorted(flow_data['query_times'])
        response_times = sorted(flow_data['response_times'])
        query_lengths = flow_data['query_lengths']
        response_lengths = flow_data['response_lengths']
        rr_types = flow_data['rr_types']
        
        entropy = self.shannon_entropy(domain)
        fqdn_len = self.fqdn_length(domain)
        subdomain_len = self.subdomain_length(domain)
        lbl_count = self.label_count(domain)
        cons_ratio = self.consonant_ratio(domain)
        meaningful_ratio = self.meaningful_substring_ratio(domain)
        rr_type = rr_types[0] if rr_types else 0
        
        pkt_lens = query_lengths + response_lengths
        pkt_len_bins = self._discrete_packet_bins(pkt_lens)
        
        inter_arrival = self._query_inter_arrival(query_times)
        
        rtt_values = self._compute_rtt(query_times, response_times)
        avg_rtt = np.mean(rtt_values) if rtt_values else 0
        
        req_bytes = sum(query_lengths)
        resp_bytes = sum(response_lengths)
        req_resp_ratio = req_bytes / resp_bytes if resp_bytes > 0 else 0
        
        access_miss, access_hit, cache_hit = self._compute_cache_metrics(flow_data)
        
        unique_hostnames = len(flow_data['domains'])
        
        return {
            'pcap_file': os.path.basename(pcap_path),
            'label': label,
            'domain': domain,
            'domain_shannon_entropy': entropy,
            'fqdn_length': fqdn_len,
            'subdomain_length': subdomain_len,
            'label_count': lbl_count,
            'consonant_ratio': cons_ratio,
            'meaningful_substring_ratio': meaningful_ratio,
            'rr_type': rr_type,
            'pkt_len_bin_0_100': pkt_len_bins[0],
            'pkt_len_bin_100_200': pkt_len_bins[1],
            'pkt_len_bin_200_400': pkt_len_bins[2],
            'pkt_len_bin_400_800': pkt_len_bins[3],
            'pkt_len_bin_800_plus': pkt_len_bins[4],
            'access_misscount': access_miss,
            'access_hit_ratio': access_hit,
            'cache_hit_ratio': cache_hit,
            'unique_hostnames_per_domain': unique_hostnames,
            'query_inter_arrival_mean': inter_arrival['mean'],
            'query_inter_arrival_std': inter_arrival['std'],
            'query_inter_arrival_min': inter_arrival['min'],
            'query_inter_arrival_max': inter_arrival['max'],
            'response_latency_rtt_mean': avg_rtt,
            'response_latency_rtt_min': min(rtt_values) if rtt_values else 0,
            'response_latency_rtt_max': max(rtt_values) if rtt_values else 0,
            'request_response_byte_ratio': req_resp_ratio,
        }

    def _discrete_packet_bins(self, pkt_lens: list) -> list:
        """Discrete packet length bins"""
        bins = [0, 0, 0, 0, 0]
        for l in pkt_lens:
            if l <= 100:
                bins[0] += 1
            elif l <= 200:
                bins[1] += 1
            elif l <= 400:
                bins[2] += 1
            elif l <= 800:
                bins[3] += 1
            else:
                bins[4] += 1
        return bins

    def _query_inter_arrival(self, query_times: list) -> dict:
        """Compute query inter-arrival statistics"""
        if len(query_times) < 2:
            return {'mean': 0, 'std': 0, 'min': 0, 'max': 0}
        intervals = [query_times[i+1] - query_times[i] for i in range(len(query_times)-1)]
        return {
            'mean': np.mean(intervals),
            'std': np.std(intervals),
            'min': np.min(intervals),
            'max': np.max(intervals)
        }

    def _compute_rtt(self, query_times: list, response_times: list) -> list:
        """Compute RTT by matching queries to responses"""
        rtts = []
        for qt in query_times:
            matching_responses = [rt for rt in response_times if rt >= qt]
            if matching_responses:
                rtts.append(min(matching_responses) - qt)
        return rtts

    def _compute_cache_metrics(self, flow_data: dict) -> tuple:
        """Compute cache-related metrics (simplified heuristic)"""
        queries = len(flow_data['queries'])
        responses = len(flow_data['responses'])
        
        if queries == 0:
            return 0, 0, 0
            
        access_miss = max(0, queries - responses)
        access_hit = responses / queries if queries > 0 else 0
        cache_hit = responses / queries if queries > 0 else 0
        
        return access_miss, access_hit, cache_hit


def main():
    analyzer = DNSPacketAnalyzer()
    base_path = "DNS-Tunnel-Datasets-main"
    
    categories = {
        'tunnel': 'tunnel',
        'normal/normal': 'normal',
        'wildcard': 'wildcard',
        'crossEndPoint': 'crossEndPoint',
        'unkownTunnel': 'unkownTunnel'
    }
    
    all_records = []
    
    for cat_path, label in categories.items():
        full_path = os.path.join(base_path, cat_path)
        if not os.path.exists(full_path):
            print(f"Path not found: {full_path}")
            continue
            
        pcap_files = []
        for root, dirs, files in os.walk(full_path):
            for f in files:
                if f.endswith(('.pcap', '.pcapng', '.cap')):
                    pcap_files.append(os.path.join(root, f))
        
        print(f"Processing {label}: {len(pcap_files)} files")
        
        for pcap_file in pcap_files:
            try:
                records = analyzer.process_pcap(pcap_file, label)
                all_records.extend(records)
                print(f"  {os.path.basename(pcap_file)}: {len(records)} flows")
            except Exception as e:
                print(f"  Error processing {pcap_file}: {e}")
    
    df = pd.DataFrame(all_records)
    output_path = "dns_features.csv"
    df.to_csv(output_path, index=False)
    print(f"\nTotal records: {len(df)}")
    print(f"Saved to: {output_path}")
    print(f"Columns: {list(df.columns)}")
    print(f"\nLabel distribution:")
    print(df['label'].value_counts())
    

if __name__ == "__main__":
    main()