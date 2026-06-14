from scapy.all import *

packets = []

# Normal traffic
for i in range(5):
    packets.append(IP(src="192.168.1.10", dst="8.8.8.8")/TCP(sport=50000+i, dport=443))

# Port scan: one IP hitting many ports on a target
for port in range(20, 35):
    packets.append(IP(src="10.0.0.99", dst="192.168.1.10")/TCP(sport=4444, dport=port))

# Unencrypted HTTP traffic
packets.append(IP(src="192.168.1.10", dst="93.184.216.34")/TCP(sport=55000, dport=80))

# Telnet traffic
packets.append(IP(src="192.168.1.10", dst="192.168.1.5")/TCP(sport=55001, dport=23))

wrpcap("data/test_attack.pcap", packets)
print("Test pcap generated: data/test_attack.pcap")