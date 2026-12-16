# banana-peel-trap-planter-BPTP-V0.4-
a honeypot traps planter under the name (BPTP)
-this is a tool that i made its basically a tool that plant honeypot traps to the website you write
-it was built because i was eating a banana and i thought why dont i make the honeypots planting easier

using method                                                         
> *One wrong step. A thousand signals.*  
> A lightweight, zero-dependency Cyber Deception & Cryptographic Evidence Platform.

Banana Peel Trap (BPT) lets defenders deploy realistic decoy endpoints (/.env, /admin, /api/v1/debug), inspect security headers on websites they own, classify suspicious reconnaissance in real time, and seal every recorded event inside a tamper-evident *HMAC-SHA256 hash chain*.



## Features

- *Deception Listener (127.0.0.1:8080):* Serves convincing honeypot traps (/.env, /admin, /api/v1/debug) completely isolated from the operator dashboard.
- *Tactical Operator Console (127.0.0.1:9000):* Web dashboard to arm decoys for owned domains, audit missing HTTP security headers, and monitor live attacker slips.
- *Threat Classification:* Automatically tags interactions by intent (SECRET_FILE_HARVEST, CREDENTIAL_PROBE, API_ENUMERATION, SURFACE_SCAN).
- *Tamper-Evident Evidence Chain:* Links every logged event to the previous entry's HMAC-SHA256 signature (prev_hash -> entry_hash) in bpt_evidence.jsonl.

---

## Quickstart (Windows / Linux / Kali)

Requires *Python 3.10+* (no external pip packages needed).

1. *Clone the repository:*
   bash
   git clone https://github.com<YOUR-USERNAME>/banana-peel-trap.git
   cd banana-peel-trap
   

2. *Start Banana Peel Trap:*
   bash
   # On Windows
   py bpt.py

   # On Linux / Kali / macOS
   python3 bpt.py
   

3. *Open the Consoles:*
   - *Operator Dashboard:* Open http://127.0.0.1:9000 in your browser.
   - *Trigger a Trap:* Visit http://127.0.0 or http://127.0.0 (or click the *TEST* chips inside the dashboard), then refresh :9000 to see the sealed event.



## Verify Log Integrity (CLI Audit)

Verify at any time that no one has edited, deleted, or reordered records in bpt_evidence.jsonl:

bash
py bpt.py --verify


If even a single character in the log file is altered, BPT flags the exact sequence number where the cryptographic seal broke.



## Responsible Use Disclaimer

Banana Peel Trap is built strictly for *authorized defensive security research and owned infrastructure*. Never deploy real credentials inside decoys, and never scan third-party websites without explicit written permission.
