# Claude prompts — ARP spoofing detection project

Copy/paste these prompts into Claude (one at a time). Each prompt already contains the project context, so Claude does not need to guess your setup.

---

## CONTEXT TO KEEP IN MIND (paste once at the start of the chat)

> I am working on a network security mini-project: an ARP spoofing detection tool.
> - Attacker VM: Kali Linux, `10.0.10.5`, MAC `08:00:27:5A:87:BC`, interface `eth0`.
> - Victim VM: Ubuntu, `10.0.10.4`, interface `enp0s3`, MAC `08:00:27:99:45:53`.
> - Gateway: `10.0.10.1`, real MAC `52:54:00:12:35:00`.
> - Both VMs are on the VirtualBox NAT network named `pentest` (`10.0.10.0/24`).
> - The detector is Python + Scapy (`arp_detector.py`). It keeps an IP → MAC table and writes an alert whenever an ARP reply claims a different MAC for an IP already seen.
> - The source of truth is the Git repo `https://github.com/eyabenkhadem-cloud/arp-detector`. After any code change in VS Code I commit/push, then `git pull` on Ubuntu before running.
> - Evidence (logs, attack details, screenshots) goes into the `evidence/` folder.
> - The final report is a Word file (`Khedmet tp sammoud.docx`) which already contains my screenshots.
> Answer in clear, simple language. Give me ready-to-use commands and text I can paste into my report. Do not invent results: if you do not have a log, say what the log should show.

---

## PROMPT 1 — Understand and review the detector code

> Here is my `arp_detector.py`:
> [paste the code]
> Explain in plain words how it detects ARP spoofing. Then list 3 concrete weaknesses (for example: does it handle ARP requests, the first-seen MAC, repeated alerts, interface selection?) and propose a minimal patch for each. Keep the code style simple and close to the original. Do not rewrite the whole file unless I ask.

## PROMPT 2 — Write the report introduction and topology

> Write the "Introduction" and "Network topology" sections of my ARP spoofing detection report.
> Required content: what ARP does, what ARP spoofing/poisoning is, why it is dangerous (man-in-the-middle), the goal of the project (detect the attack with a small Scapy sniffer), and a description of the lab setup (Kali attacker 10.0.10.5, Ubuntu victim 10.0.10.4, gateway 10.0.10.1, VirtualBox NAT network pentest). Use a neutral academic tone, 250–350 words total, with a small table of the machines (role / IP / MAC / interface).

## PROMPT 3 — Write the methodology / commands section

> Write the "Methodology" section of my report. It must describe, step by step, what was done on each VM:
> 1. On Ubuntu: `git pull` in `~/arp-detector`, check Scapy is installed, seed the ARP cache with `arp -n`/`arping`, then run `python3 arp_detector.py` so it logs into `evidence/alerts.log`.
> 2. On Kali: run a short spoofing burst with `timeout 12s arpspoof -i eth0 -t 10.0.10.4 10.0.10.1`.
> 3. Stop the attack, save the detector output and the `arp -n` table before/after.
> Present it as a numbered procedure with the exact commands in code blocks and one sentence explaining what each command does.

## PROMPT 4 — Analyse the detection logs

> Here is the content of my `evidence/alerts.log` and the detector terminal output:
> [paste logs]
> Analyse it: at what time did the attack start, which IP/MAC binding changed, what was the legitimate MAC and what MAC was claimed instead, and how many alerts were produced? Explain why this proves the detector worked. If the log is empty or unclear, tell me what to check (interface, timing, ARP cache already poisoned, Scapy permissions).

## PROMPT 5 — Write the results and discussion section

> Using these facts — legitimate gateway MAC `52:54:00:12:35:00`, spoofed MAC `08:00:27:5A:87:BC` (Kali), victim `10.0.10.4`, attack duration ~12 s, detector raised an alert on the IP→MAC change — write the "Results and discussion" section of the report (300–400 words). Include: what the victim's ARP cache looked like during the attack, why traffic would be redirected through Kali, how fast the detector reacted, and two limitations of this simple approach (e.g. no alert if the attacker is seen first, no cryptographic validation, only ARP replies are inspected).

## PROMPT 6 — Improve the detector (optional, only if I ask)

> Propose a small upgrade to my detector that keeps a trusted binding file (`trusted_bindings.json`) for the gateway MAC. The tool should load a known-good IP→MAC map at startup and alert immediately if an ARP reply contradicts it, even on the first packet. Show only the changed functions, explain how to fill `trusted_bindings.json`, and remind me to commit/push on Windows then `git pull` on Ubuntu before testing again.

## PROMPT 7 — Write the conclusion

> Write a short "Conclusion" (150–200 words) for my ARP spoofing detection mini-project. Mention: the attack was reproduced in a controlled VirtualBox lab, the Scapy sniffer detected the MAC inconsistency, the tool is lightweight and suitable for a small LAN, and the main improvements would be trusted MAC baselines, alert throttling and integration with a SIEM. Keep it factual — do not claim results that are not in my logs.

## PROMPT 8 — Final proofreading of the Word report

> Here is the text of my report (paste the sections you wrote above). Proofread it: fix grammar, remove repetition, make the tense consistent (past tense for the experiment), and keep technical terms accurate (ARP reply = op 2, cache poisoning, man-in-the-middle). Return only the corrected text, section by section. Do not add new experimental results.

---

## Bonus: prompt to generate the attack-details evidence file

> Create a plain-text `evidence/attack_details.txt` template for my ARP spoofing test. It should contain fields for: date, attacker IP/MAC/interface, victim IP/interface, gateway IP/real MAC/spoofed MAC, exact attack command, attack duration, detector command, time of first alert, number of alerts, and a short observation. Fill in the values I give you and leave the rest as `TBD`.
