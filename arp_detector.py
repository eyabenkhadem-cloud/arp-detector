from scapy.all import sniff, ARP

def handle_packet(packet):
    if packet.haslayer(ARP):
        arp = packet[ARP]
        op_type = "REQUEST" if arp.op == 1 else "REPLY" if arp.op == 2 else f"OP={arp.op}"
        print(f"[{op_type}] {arp.psrc} is at {arp.hwsrc}")

sniff(iface="enp0s8", filter="arp", prn=handle_packet, store=False)