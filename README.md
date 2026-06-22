# SecureDoc Chain — Hackathon Prototype

A high-impact prototype for **Secure Document Sharing** by **Cryptographiccollective**.

## The problem (real world)

Organisations share sensitive files every day — legal contracts, medical records, research data, financial reports — but email attachments and cloud links offer weak proof of **who accessed what**, **whether the file was altered**, and **when access should automatically end**. SecureDoc Chain demonstrates a zero-trust architecture that solves this without putting confidential content on a blockchain.

## What it demonstrates

| Capability | Why it matters |
|---|---|
| AES-authenticated encryption (Fernet) | Confidentiality — ciphertext is useless without keys |
| Per-document keys wrapped by a vault master key | Production-style envelope encryption |
| SHA-256 document fingerprints | Integrity — any change is detectable |
| Off-chain encrypted file storage | Realistic architecture; blockchains are bad for large blobs |
| Tamper-evident chained audit ledger | Non-repudiation — every action is linked and verifiable |
| Owner-controlled grant / revoke | Least-privilege access control |
| **Time-bound access grants** | Mirrors NDAs, contractor windows, court-ordered disclosure |
| **Classification policy gate** | Confidential / Highly Confidential requires explicit acknowledgment |
| **Forensic access receipts** | Downloadable JSON proof tied to a ledger block hash |
| **QR fingerprint verification** | Auditors verify printed or emailed copies without logging in |
| **Sensitive-data classifier** | Detects PII and category keywords; actions: safe, warn, block, redact |
| **Explainable policy log** | Shows why each file was allowed, warned, blocked, or redacted |
| **Resubmission policy** | Re-scans edited uploads and compares against the previous version |
| **Chain of custody timeline** | Full lifecycle per document for compliance and forensics |
| Live tampering attack simulation | Proves integrity checks block silent modification |
| Exportable audit evidence | Judges and auditors get immutable-style proof |

## Quick start

1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Run:

```bash
pip install -r requirements.txt
streamlit run app.py
```

4. Open the local address shown by Streamlit, normally:
   `http://localhost:8501`

Windows users can double-click `START_WINDOWS.bat`.

## Best 5-minute judge demonstration

1. Act as **Cryptographiccollective**.
2. Upload a PDF or text file, choose **Highly Confidential**, and click **Encrypt and register**.
3. Open **Share Access**, grant **Team4** access with **1 hour (demo)** expiry — explain this models temporary contractor access.
4. Open **Verify Integrity** and show the **QR fingerprint** — anyone can later confirm a copy matches the ledger.
5. Change sidebar identity to **Team4**.
6. Open **Access Document**, acknowledge the classification policy, decrypt, and download the **access receipt** (forensic proof).
7. Switch back to **Cryptographiccollective**, open **Attack Test**, and tamper with the encrypted file.
8. Switch to **Team4** and try opening again — blocked because the hash changed.
9. Open **Chain of Custody** — show the full lifecycle for that document.
10. Open **Activity Log**, verify the chain is valid, and export the ledger JSON.

## Architecture

```text
User Browser
    |
    v
Streamlit Application
    |-- Identity and access-control checks (incl. expiry)
    |-- Classification policy acknowledgment
    |-- SHA-256 integrity verification
    |-- Fernet authenticated encryption
    |
    +--> Encrypted off-chain vault: data/encrypted_files/
    |
    +--> Tamper-evident ledger: data/ledger.json
         Each block contains the previous block hash
         Events: register, grant, revoke, access, verify, attack
```

## What makes this different from a generic "encrypt + blockchain" demo

Most hackathon projects stop at encryption. SecureDoc Chain adds **operational security** features teams actually deploy:

- **Time-bound sharing** — access expires without manual revoke (GDPR data-minimisation, contractor offboarding).
- **Forensic receipts** — every successful decrypt produces a certificate referencing a ledger block; useful in legal discovery.
- **QR portability** — fingerprint travels with the document; verification does not require app access.
- **Chain of custody** — one view for auditors answering "show me everything that happened to document X".
- **Off-chain content, on-chain evidence** — the design pattern used by enterprise document vaults and healthcare blockchains.

## Real-world use cases

- **Legal**: prove a contract PDF viewed by counsel was unchanged since registration.
- **Healthcare**: share imaging reports with time-limited specialist access and full audit trail.
- **Research / IP**: control who sees pre-publication data; revoke instantly on leak suspicion.
- **Finance**: auditors independently verify report hashes against an immutable event log.
- **Government**: classified briefings with classification acknowledgment and custody tracking.

## Important security design

The document itself is **not stored on-chain**. Only fingerprints, permissions and events are registered in the ledger. This avoids exposing confidential content and reflects a realistic blockchain document-sharing architecture.

## Prototype limitations (be honest with judges)

This offline version stores the master key locally to make the hackathon demo fast and reliable. A production system should use:

- Hardware security module or cloud key-management service
- Decentralised identity or enterprise SSO (Azure AD, Okta)
- A deployed smart contract on a permissioned blockchain or Ethereum testnet
- IPFS / private object storage (S3, Azure Blob)
- Multi-factor authentication
- Independent security testing and formal smart-contract review

## Team

**Cryptographiccollective** — Cybersecurity Hackathon

See `JUDGE_DEMO_SCRIPT.md` for the full pitch script.
