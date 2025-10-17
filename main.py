import pyshark
import json
from datetime import datetime
import os

input_dir = "data"
output_dir = "output"

os.makedirs(output_dir, exist_ok=True)

for filename in os.listdir(input_dir):
    if filename.lower().endswith((".pcap", ".pcapng", ".dmp", ".gz")):
        file_path = os.path.join(input_dir, filename)
        print(f"Processing: {filename}")

        cap = pyshark.FileCapture(file_path)

        events = []
        sequence_id = 1

        for packet in cap:
            try:
                timestamp = datetime.utcfromtimestamp(float(packet.sniff_timestamp)).isoformat() + "Z"
                src = packet.ip.src if 'IP' in packet else 'N/A'
                dst = packet.ip.dst if 'IP' in packet else 'N/A'
                protocol = packet.highest_layer

                event = {
                    "event": "Network_Packet",
                    "actor": src,
                    "target": dst,
                    "location": "Network",
                    "timestamp": timestamp,
                    "source": "pcap",
                    "sequence_id": f"NET-{sequence_id}",
                    "causal_context": f"Protocol:{protocol}",
                    "data_dependencies": [protocol]
                }

                events.append(event)
                sequence_id += 1
            except Exception:
                continue

        cap.close()

        json_filename = os.path.splitext(filename)[0] + ".json"
        json_path = os.path.join(output_dir, json_filename)

        with open(json_path, "w") as f:
            json.dump(events, f, indent=2)

        print(f"Saved: {json_path}")

print("Processing complete.")
