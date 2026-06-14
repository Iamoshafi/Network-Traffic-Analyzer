# Network Traffic Analyzer
A Python tool that reads network packet captures (.pcap files), extracts structured traffic data, detects suspicious network behavior, and visualizes traffic patterns — with findings mapped to the MITRE ATT&CK framework.

## Why I built this
Understanding network traffic is a core skill for any security analyst. This project goes beyond reading about packet analysis — it builds the detection logic from scratch, using real captured traffic as input.

## What it detects
- **Port Scans** — one IP probing many ports on a target in quick succession
- **Unencrypted Traffic** — HTTP, Telnet, and FTP connections that expose data in plaintext
- **ARP Spoofing** — duplicate MAC addresses claiming the same IP,a classic man-in-the-middle setup

Each alert is mapped to a MITRE ATT&CK technique ID.

## Visualization
Generates a traffic report chart showing protocol breakdown and top source IPs, saved automatically as `traffic_report.png`.

![Traffic Report](traffic_report.png)

## How to run it
pip install -r requirements.txt
python traffic_analyzer.py

To test detection rules against simulated attack traffic:

python generate_test_pcap.py
python traffic_analyzer.py

## Example output
=== SECURITY ALERTS ===
[Port Scan Detected] 10.0.0.99 probed 15 unique ports on 192.168.1.10
    → MITRE ATT&CK: T1046 - Network Service Discovery
[Unencrypted Traffic] HTTP traffic (port 80) detected to 93.184.216.34
    → MITRE ATT&CK: T1040 - Network Sniffing (risk of interception)

## Limitations & future improvements
- Detection thresholds are static — a production tool would baseline normal traffic patterns per network and flag deviations dynamically
- Only handles TCP, UDP, and ARP — no application-layer inspection (e.g. DNS tunneling, HTTP payload analysis)
- No timestamps on packets in the current parser — adding time-based analysis would improve port scan detection accuracy
- Next steps: live capture mode, DNS anomaly detection, alert severity scoring