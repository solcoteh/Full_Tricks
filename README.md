# Full_Tricks

A curated collection of penetration-testing and CTF tricks, payloads, commands, and cheat sheets — covering web exploitation, privilege escalation, password attacks, Windows/Linux commands, forensics, and attack/defense techniques.

> These notes are intended for authorized security testing, CTF challenges, and educational use only.

## Contents

| Category | Files |
|---|---|
| **General** | [Full_Trick.md](General/Full_Trick.md) — shells, payloads, port forwarding, RDP, file transfer, enumeration, services |
| **Web Exploit** | [Web-Exploit.md](Web-Exploit/Web-Exploit.md) — recon & enumeration, SSTI, SSRF, LFI-to-RCE, JWT, hash length extension, collision attacks, insecure deserialisation, race conditions |
| **SQL Injection** | [SQL-Injection/](Web-Exploit/SQL-Injection/README.md) — SQLi notes, GBK encoding bypass, MySQL/MSSQL payloads |
| **LFI / RFI** | [LFI-RFI/](Web-Exploit/LFI-RFI/README.md) — PHP wrapper payloads, php://filter, data:// and automation scripts |
| **Privilege Escalation** | [Linux-Privilege-Escalation.md](Privilege-Escalation/Linux-Privilege-Escalation.md), [Windows-Privilege-Escalation.md](Privilege-Escalation/Windows-Privilege-Escalation.md) |
| **Password Attacks** | [Password-Attacks.md](Password-Attacks/Password-Attacks.md), [John-Rule.PNG](Password-Attacks/John-Rule.PNG) — wordlists, brute force, Hydra, John rules |
| **Windows** | [cmd.md](Windows/cmd.md), [Powershell-Command.md](Windows/Powershell-Command.md), [icacls.md](Windows/icacls.md) |
| **Attack & Defense** | [Attack&Defence.md](Attack-Defense/Attack%26Defence.md), [Defense_Tricks.md](Attack-Defense/Defense_Tricks.md) — KoTH tricks, hardening, rootkit removal |
| **Forensics** | [Forensic.md](Forensic/Forensic.md), [Flag_Finder.md](Forensic/Flag_Finder.md) |
| **Tools** | [Tools/](Tools/README.md) — companion repositories: [Hash_Fixer](Tools/Hash_Fixer.md), [ssh-Attack-with-id_rsa](Tools/ssh-Attack-with-id_rsa.md), [CAPTCHA](Tools/CAPTCHA.md), [AzaziL_zip-slip_Tool](Tools/AzaziL_zip-slip_Tool.md) |

## Repository Structure

```text
Full_Tricks/
├── README.md
├── General/
│   └── Full_Trick.md
├── Web-Exploit/
│   ├── README.md
│   ├── Web-Exploit.md
│   ├── SQL-Injection/
│   │   ├── README.md
│   │   ├── SQL_injection_PayLoads.md
│   │   ├── SQLi_GBK-Encode_Payloads.md
│   │   └── SQLi_GBK_Vunlerability.md
│   └── LFI-RFI/
│       ├── README.md
│       ├── PHP_Payloads.md
│       ├── PHP_Filter_Payloads.md
│       ├── PHP_Data_Payloads.md
│       ├── PHP_Filter_Tester.py
│       ├── README_PHP_Filter_Baypass.md
│       ├── PHP_Data_Baypass.py
│       └── README_PHP_Data_Baypass.md
├── Privilege-Escalation/
│   ├── Linux-Privilege-Escalation.md
│   └── Windows-Privilege-Escalation.md
├── Password-Attacks/
│   ├── Password-Attacks.md
│   └── John-Rule.PNG
├── Windows/
│   ├── cmd.md
│   ├── Powershell-Command.md
│   └── icacls.md
├── Attack-Defense/
│   ├── Attack&Defence.md
│   └── Defense_Tricks.md
├── Forensic/
│   ├── Forensic.md
│   └── Flag_Finder.md
└── Tools/
    ├── README.md
    ├── Hash_Fixer.md
    ├── ssh-Attack-with-id_rsa.md
    ├── CAPTCHA.md
    └── AzaziL_zip-slip_Tool.md
```
