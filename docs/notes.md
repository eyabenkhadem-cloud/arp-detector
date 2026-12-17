# Project notes — ARP spoofing detection

## Goal
Detect ARP spoofing/poisoning on the local network with a small Python/Scapy tool and document the attack + detection in a Word report.

## Lab (VirtualBox)
- NAT network: `pentest` 10.0.10.0/24, gateway 10.0.10.1 (real MAC `52:54:00:12:35:00`)
- Attacker: Kali `kali-linux-2026.2-virtualbox-amd64` — 10.0.10.5, MAC `08:00:27:5A:87:BC`, iface `eth0` (user `kali` / `kali`)
- Victim/detector: Ubuntu `ubuntu 20 dns` — 10.0.10.4 on `enp0s3` (MAC `08:00:27:99:45:53` per VBox NIC, confirm in-guest), user `eya` / `eyacloud@`
- Do NOT use `ubuntu 20 Clone` for this test.

## Source of truth
- Git repo: https://github.com/eyabenkhadem-cloud/arp-detector
- Workflow: edit in VS Code on Windows -> commit/push -> `git pull` on Ubuntu -> run.

## How to run (Ubuntu, victim)
```bash
cd ~/arp-detector
git pull
sudo apt-get install -y python3-scapy iputils-arping   # if needed
arp -n                                                 # baseline
sudo python3 arp_detector.py | tee evidence/detection_run.log
```
The detector prints ARP replies and writes `[ALERT] ...` lines to `evidence/alerts.log` when an IP changes MAC.

## How to attack (Kali, attacker)
```bash
sudo arpspoof -i eth0 -t 10.0.10.4 10.0.10.1
# or short burst:
sudo timeout 12s arpspoof -i eth0 -t 10.0.10.4 10.0.10.1
```

## Evidence to collect
- `evidence/alerts.log` (detector alerts)
- `evidence/detection_run.log` (terminal output)
- `evidence/attack_details.txt` (filled template)
- screenshots in `evidence/screenshots/` and inserted into the Word report

## Report
- Word file: `C:\Users\ASUS\Desktop\01 - Cours & TP\Reseaux & Securite\Khedmet tp sammoud.docx`
- Keep existing 39 images intact; append new screenshots/sections.

## Status (2026-12-17)
- Prompts saved in `docs/prompts.md`.
- 3 VM-state screenshots captured and inserted into the Word report (images now 42).
- Blocker: cannot run commands in `ubuntu 20 dns` yet (Guest Additions execution service not ready). User is starting `vboxservice` in the VM console. After that, resume with guestcontrol: verify scapy, `git pull`, run detector, launch attack from Kali, collect logs, insert results into Word.
