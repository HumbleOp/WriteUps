# WriteUps

Walkthroughs of the rooms and machines I solve on my way into offensive security. Each one documents the full path — from enumeration to root — and, where it fits, a short blue-team section on how the box should have been defended.

These are beginner-friendly on purpose: I explain **why** each step works, not just the commands to copy. Written in English.

## Writeups

| Room | Platform | Difficulty | Topics |
|---|---|---|---|
| [Dreaming](./Dreaming) | TryHackMe | Easy | Pluck CMS, .phar upload bypass (CVE-2020-29607), OS command injection, Python module hijacking, sudo privesc chain |
| [Skynet](./Skynet) | TryHackMe | Easy | Samba / SMB enumeration, SquirrelMail brute force, Cuppa CMS RFI (CVE-2022-25486), tar wildcard injection |
| [Overpass 2 — Hacked](./Overpass2) | TryHackMe | Easy | PCAP forensics (Wireshark), reverse-shell analysis, hash cracking (Hashcat), SSH backdoor, SUID privesc |

## How each writeup is laid out

- **Attack rooms:** Enumeration → Exploitation → Privilege Escalation, closing with a blue-team **Detection & Defense** section — what the attack left behind and how it would have been caught or prevented.
- **Mixed blue/red rooms** (like Overpass 2): forensics first (reconstructing the breach from the evidence), then the hands-on attack to get back in, closing with **What _X_ Got Wrong**.

## Where I'm headed

Working toward offensive-security certifications: Security+ → eJPT → HTB CPTS → OSCP.
