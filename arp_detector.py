from scapy.all import sniff, ARP
from datetime import datetime

ip_mac_table = {}  # { "192.168.56.2": "08:00:27:5d:18:3b" }

def log_alert(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print("[ALERT] " + line)
    with open("evidence/alerts.log", "a") as f:
        f.write(line + "\n")

def process_packet(pkt):
    if not pkt.haslayer(ARP):
        return

    arp = pkt[ARP]

    # op=1 -> requête ("who has"), op=2 -> réponse ("is at")
    if arp.op != 2:
        print(f"[REQUEST] {arp.pdst} ?")
        return

    sender_ip = arp.psrc
    sender_mac = arp.hwsrc

    if sender_ip in ip_mac_table:
        known_mac = ip_mac_table[sender_ip]
        if known_mac != sender_mac:
            log_alert(
                f"ARP SPOOFING SUSPECTED: {sender_ip} was {known_mac}, "
                f"now claimed by {sender_mac}"
            )
            # on met quand même à jour pour ne pas re-alerter en boucle sur chaque paquet
            ip_mac_table[sender_ip] = sender_mac
        else:
            print(f"[REPLY] {sender_ip} is at {sender_mac} (unchanged)")
    else:
        ip_mac_table[sender_ip] = sender_mac
        print(f"[REPLY] {sender_ip} is at {sender_mac} (learned)")

if __name__ == "__main__":
    print("ARP detector started. Listening for ARP traffic...")
    sniff(filter="arp", prn=process_packet, store=False)