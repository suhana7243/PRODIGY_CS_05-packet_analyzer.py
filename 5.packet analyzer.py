from scapy.all import rdpcap, IP, TCP, UDP, ICMP

packets = rdpcap("/home/suhana/Desktop/prodigy task/traffic2.pcapng")

print("Network Packet Analyzer\n")

for pkt in packets:
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst

        if TCP in pkt:
            proto = "TCP"
        elif UDP in pkt:
            proto = "UDP"
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = "Other"

        print(f"Source: {src} → Destination: {dst} | Protocol: {proto}")
