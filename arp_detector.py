from scapy.all import sniff, ARP
from datetime import datetime
import argparse
import os

ip_mac_table = {}  # { "192.168.56.2": "08:00:27:5d:18:3b" }


def log_alert(message, log_path):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print("[ALERT] " + line)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def process_packet(pkt):
    if not pkt.haslayer(ARP):
        return

    arp = pkt[ARP]

    # op=1 -> request ("who has"), op=2 -> reply ("is at")
    if arp.op != 2:
        print(f"[REQUEST] who has {arp.pdst}? tell {arp.psrc} ({arp.hwsrc})")
        return

    sender_ip = arp.psrc
    sender_mac = arp.hwsrc.lower()

    if sender_ip in ip_mac_table:
        known_mac = ip_mac_table[sender_ip]
        if known_mac != sender_mac:
            log_alert(
                f"ARP SPOOFING SUSPECTED: {sender_ip} was {known_mac}, now claimed by {sender_mac}",
                LOG_PATH,
            )
            # update to avoid spamming the same alert for every packet
            ip_mac_table[sender_ip] = sender_mac
    else:
        ip_mac_table[sender_ip] = sender_mac
        print(f"[INFO] Learned: {sender_ip} -> {sender_mac}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple ARP spoofing detector")
    parser.add_argument("-i", "--iface", default=None, help="Interface to sniff (e.g. enp0s8). Default: scapy default")
    parser.add_argument("--log", default="evidence/alerts.log", help="Alert log file path")
    args = parser.parse_args()

    LOG_PATH = args.log
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

    print("=== ARP Spoofing Detector ===")
    print("Auteur: Eya Belkhadem - 3eme IRS1 (monome)")
    print(f"Sniffing ARP... Ctrl+C to stop. iface={args.iface or 'default'} log={LOG_PATH}")
    sniff(filter="arp", iface=args.iface, prn=process_packet, store=0)
