from scapy.all import *

def process_packet(packet):

    print("\n====================")

    if IP in packet:

        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")

        # TCP
        if TCP in packet:
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port : {packet[TCP].dport}")

        # UDP
        elif UDP in packet:
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port : {packet[UDP].dport}")

        # ICMP
        elif ICMP in packet:
            print("Protocol       : ICMP")

        print(f"Packet Length  : {len(packet)} bytes")


print("Starting Packet Sniffer...")
print("Press CTRL + C to stop\n")

sniff(prn=process_packet, store=False)