from scapy.all import rdpcap, IP, TCP, UDP, ARP
import pandas as pd
import matplotlib.pyplot as plt


def parse_pcap(filepath):
    """Read a pcap file and extract packet data into a DataFrame."""
    packets = rdpcap(filepath)
    records = []

    for packet in packets:
        record = {
            'src_ip': None,
            'dst_ip': None,
            'protocol': None,
            'src_port': None,
            'dst_port': None,
            'size': len(packet)
        }

        # Extract IP layer info if present
        if packet.haslayer(IP):
            record['src_ip'] = packet[IP].src
            record['dst_ip'] = packet[IP].dst

        # Identify protocol and extract ports
        if packet.haslayer(TCP):
            record['protocol'] = 'TCP'
            record['src_port'] = packet[TCP].sport
            record['dst_port'] = packet[TCP].dport
        elif packet.haslayer(UDP):
            record['protocol'] = 'UDP'
            record['src_port'] = packet[UDP].sport
            record['dst_port'] = packet[UDP].dport
        elif packet.haslayer(ARP):
            record['protocol'] = 'ARP'
            record['src_ip'] = packet[ARP].psrc
            record['dst_ip'] = packet[ARP].pdst

        # Only keep packets we could identify
        if record['protocol']:
            records.append(record)

    df = pd.DataFrame(records)
    return df

def detect_port_scan(df, threshold=10):
    """
    Flag IPs hitting many different destination ports on the same target.
    A port scanner probes many ports quickly to find open ones.
    """
    alerts = []
    tcp = df[df['protocol'] == 'TCP']

    for src_ip, group in tcp.groupby('src_ip'):
        # For each target IP, count how many unique ports were probed
        port_counts = group.groupby('dst_ip')['dst_port'].nunique()
        for dst_ip, port_count in port_counts.items():
            if port_count >= threshold:
                alerts.append({
                    'alert_type': 'Port Scan Detected',
                    'src_ip': src_ip,
                    'details': f"{src_ip} probed {port_count} unique ports on {dst_ip}"
                })

    return alerts


def detect_arp_spoofing(df):
    """
    Flag cases where the same IP address appears with multiple MAC addresses.
    In ARP spoofing, an attacker sends fake ARP replies to poison the ARP cache,
    making their MAC address associated with a legitimate IP (e.g. the gateway).
    """
    alerts = []
    arp = df[df['protocol'] == 'ARP']

    if arp.empty:
        return alerts

    # Check if any IP has more than one MAC address claiming to own it
    ip_to_mac = arp.groupby('src_ip')['src_mac'].nunique()
    for ip, mac_count in ip_to_mac.items():
        if mac_count > 1:
            alerts.append({
                'alert_type': 'ARP Spoofing Detected',
                'src_ip': ip,
                'details': f"{ip} has {mac_count} different MAC addresses — possible ARP spoofing"
            })

    return alerts


def detect_unencrypted_traffic(df):
    """
    Flag any traffic on port 80 (HTTP) or port 23 (Telnet).
    These protocols send data in plaintext — a serious security risk.
    """
    alerts = []
    risky_ports = {80: 'HTTP', 23: 'Telnet', 21: 'FTP'}

    for port, protocol_name in risky_ports.items():
        matches = df[df['dst_port'] == port]
        if not matches.empty:
            unique_ips = matches['dst_ip'].unique()
            for ip in unique_ips:
                alerts.append({
                    'alert_type': 'Unencrypted Traffic',
                    'src_ip': None,
                    'details': f"{protocol_name} traffic (port {port}) detected to {ip} — data sent in plaintext"
                })

    return alerts


MITRE_MAPPING = {
    'Port Scan Detected': 'T1046 - Network Service Discovery',
    'ARP Spoofing Detected': 'T1557.002 - ARP Cache Poisoning',
    'Unencrypted Traffic': 'T1040 - Network Sniffing (risk of interception)'
}

def visualize_traffic(df):
    """Generate two charts: protocol breakdown and top source IPs."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle('Network Traffic Analysis', fontsize=14, fontweight='bold')

    # Chart 1: Protocol breakdown (pie chart)
    protocol_counts = df['protocol'].value_counts()
    ax1.pie(
        protocol_counts.values,
        labels=protocol_counts.index,
        autopct='%1.1f%%',
        colors=['#2196F3', '#4CAF50', '#FF9800']
    )
    ax1.set_title('Protocol Breakdown')

    # Chart 2: Top 5 source IPs (bar chart)
    top_ips = df['src_ip'].value_counts().head(5)
    ax2.barh(top_ips.index, top_ips.values, color='#2196F3')
    ax2.set_xlabel('Packet Count')
    ax2.set_title('Top 5 Source IPs')
    ax2.invert_yaxis()  # highest count at top

    plt.tight_layout()
    plt.savefig('traffic_report.png', dpi=150, bbox_inches='tight')
    print("\nChart saved as traffic_report.png")
    plt.show()

if __name__ == "__main__":
    df = parse_pcap("data/test_attack.pcap")

    print(df)
    print(f"\nTotal packets parsed: {len(df)}")
    print(f"\nProtocol breakdown:\n{df['protocol'].value_counts()}")
    print(f"\nTop source IPs:\n{df['src_ip'].value_counts().head(5)}")

    all_alerts = []
    all_alerts += detect_port_scan(df)
    all_alerts += detect_arp_spoofing(df)
    all_alerts += detect_unencrypted_traffic(df)

    visualize_traffic(df)

    print("\n=== SECURITY ALERTS ===")
    if not all_alerts:
        print("No alerts detected in this capture.")
    else:
        for alert in all_alerts:
            mitre = MITRE_MAPPING.get(alert['alert_type'], 'N/A')
            print(f"[{alert['alert_type']}] {alert['details']}")
            print(f"    → MITRE ATT&CK: {mitre}")