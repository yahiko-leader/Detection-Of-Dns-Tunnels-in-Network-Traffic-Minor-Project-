import os
import csv
import glob

base_path = "/Volumes/yahiko/CICBellEXFDNS2021"
output_path = os.path.join(base_path, "merged_attacks")

stateful_files = {
    "heavy": {
        "audio": "Heavy-attack/Attacks/stateful_features-heavy_audio.pcap.csv",
        "compressed": "Heavy-attack/Attacks/stateful_features-heavy_compressed.pcap.csv",
        "exe": "Heavy-attack/Attacks/stateful_features-heavy_exe.pcap.csv",
        "image": "Heavy-attack/Attacks/stateful_features-heavy_image.pcap.csv",
        "text": "Heavy-attack/Attacks/stateful_features-heavy_text.pcap.csv",
        "video": "Heavy-attack/Attacks/stateful_features-heavy_video.pcap.csv",
    },
    "light": {
        "audio": "Light-Attack/Attacks/stateful_features-light_audio.pcap.csv",
        "compressed": "Light-Attack/Attacks/stateful_features-light_compressed.pcap.csv",
        "exe": "Light-Attack/Attacks/stateful_features-light_exe.pcap.csv",
        "image": "Light-Attack/Attacks/stateful_features-light_image.pcap.csv",
        "text": "Light-Attack/Attacks/stateful_features-light_text.pcap.csv",
        "video": "Light-Attack/Attacks/stateful_features-light_video.pcap.csv",
    }
}

stateless_files = {
    "heavy": {
        "audio": "Heavy-attack/Attacks/stateless_features-heavy_audio.pcap.csv",
        "compressed": "Heavy-attack/Attacks/stateless_features-heavy_compressed.pcap.csv",
        "exe": "Heavy-attack/Attacks/stateless_features-heavy_exe.pcap.csv",
        "image": "Heavy-attack/Attacks/stateless_features-heavy_image.pcap.csv",
        "text": "Heavy-attack/Attacks/stateless_features-heavy_text.pcap.csv",
        "video": "Heavy-attack/Attacks/stateless_features-heavy_video.pcap.csv",
    },
    "light": {
        "audio": "Light-Attack/Attacks/stateless_features-light_audio.pcap.csv",
        "compressed": "Light-Attack/Attacks/stateless_features-light_compressed.pcap.csv",
        "exe": "Light-Attack/Attacks/stateless_features-light_exe.pcap.csv",
        "image": "Light-Attack/Attacks/stateless_features-light_image.pcap.csv",
        "text": "Light-Attack/Attacks/stateless_features-light_text.pcap.csv",
        "video": "Light-Attack/Attacks/stateless_features-light_video.pcap.csv",
    }
}

def merge_csvs(file_dict, output_file, feature_type):
    first = True
    total_rows = 0
    
    with open(output_file, 'w', newline='') as outfile:
        writer = None
        
        for intensity, files in file_dict.items():
            for file_type, rel_path in files.items():
                full_path = os.path.join(base_path, rel_path)
                if not os.path.exists(full_path):
                    print(f"File not found: {full_path}")
                    continue
                
                print(f"Processing {feature_type} - {intensity} - {file_type}: {full_path}")
                
                with open(full_path, 'r') as infile:
                    reader = csv.reader(infile)
                    headers = next(reader)
                    
                    if first:
                        new_headers = ['intensity', 'file_type'] + headers
                        writer = csv.writer(outfile)
                        writer.writerow(new_headers)
                        first = False
                    
                    for row in reader:
                        new_row = [intensity, file_type] + row
                        writer.writerow(new_row)
                        total_rows += 1
    
    print(f"Merged {feature_type}: {total_rows} rows written to {output_file}")

merge_csvs(stateful_files, os.path.join(output_path, "merged_stateful_attacks.csv"), "stateful")
merge_csvs(stateless_files, os.path.join(output_path, "merged_stateless_attacks.csv"), "stateless")

print("Done!")