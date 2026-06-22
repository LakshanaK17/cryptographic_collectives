# SecureDoc Chain

**Encrypted document sharing with intelligent content policy, tamper-evident audit trails, and zero-trust access control.**

> *Built for the Cybersecurity Hackathon by **Cryptographic Collective***

---

## Project Overview

**SecureDoc Chain** is a secure document-sharing platform that goes beyond simple file encryption. It combines **cryptography**, **blockchain-style integrity logging**, and an **explainable sensitive-data classifier** to give academic institutions confidence that documents are shared safely, accessed only by authorised parties, and never altered without detection.

Files remain **encrypted off-chain** — only document fingerprints, permissions, and security events are written to a **tamper-evident ledger**. This mirrors how secure block-chain powered file sharing systems should be used in academia; not to store confidential blobs, but to create **undeniable audit evidence**.

### At a glance

| | |
|---|---|
| **Topic** | Secure Document Sharing |
| **Team** | Cryptographic Collective |
| **Type** | Hackathon prototype (fully runnable offline demo) |
| **Interface** | Streamlit web application |
| **Demo identities** | Owner: `Cryptographiccollective` · Recipient: `Team4` |

---

## Problem Addressed

Every day, sensitive documents are shared within an institution via email and cloud links. These methods are fast, but carry significant data protection and security risks: 

| Gap in typical file sharing | Consequence |
|---|---|
| **No proof of integrity** | A contract, student record, or classified reports can be changed after sending — and nobody can prove it. |
| **Weak access accountability** | Institutions cannot reliably answer *who opened what, and when*. |
| **No automatic access expiry** | Contractor and legal access often stays open longer than it should. |
| **No upfront sensitive-data checks** | PII and classified content can be shared before anyone notices. |
| **No forensic evidence** | Audits, legal discovery, and compliance reviews lack tamper-evident proof. |

### Our solution

SecureDoc Chain applies **zero-trust document sharing**:

1. **Protect** — Scan uploads for PII and sensitive categories; encrypt before storage.
2. **Control** — Grant, revoke, or time-limit access with every change logged.
3. **Verify** — Check file integrity before decryption; block tampered content.
4. **Prove** — Export ledger events, access receipts, and QR fingerprints for auditors.

This addresses real needs in **legal**, **healthcare**, **research/IP protection**, **financial auditing**, and **government classified handling** — anywhere confidentiality, integrity, and accountability must coexist.

---

## Key Features

| Feature | Description |
|---|---|
| **AES encryption (Fernet)** | Per-document keys with envelope encryption via a vault master key |
| **SHA-256 fingerprints** | Detect any change to stored or submitted documents |
| **Tamper-evident ledger** | Hash-chained blocks for register, share, access, verify, and attack events |
| **Time-bound access** | Auto-expiring grants (1h / 24h / 7 days) for contractor-style sharing |
| **Classification gate** | Confidential documents require explicit acknowledgment before opening |
| **Sensitive-data classifier** | Detects PII and category keywords (medical, financial, export control, etc.) |
| **Explainable policy actions** | **Safe · Warn · Block · Redact** with a human-readable reason log |
| **Resubmission scanning** | Re-uploads are compared against the previous version; new risk can be blocked |
| **Forensic access receipts** | JSON proof tied to a ledger block on every successful decrypt |
| **QR fingerprint verification** | Independent authenticity check without logging into the app |
| **Chain of custody** | Full per-document lifecycle timeline |
| **Attack simulation** | Live demo proving tampering is detected and access is blocked |

---

## Technology Stack

| Layer | Technology |
|---|---|
| **Application** | Python 3.10+ |
| **Web UI** | [Streamlit](https://streamlit.io/) |
| **Encryption** | [cryptography](https://cryptography.io/) — Fernet (AES-128-CBC + HMAC) |
| **Integrity hashing** | SHA-256 |
| **Content policy engine** | Custom regex + keyword classifier (`content_classifier.py`) |
| **QR codes** | `qrcode[pil]` |
| **Off-chain storage** | Local encrypted vault (`data/encrypted_files/`) |
| **Audit ledger** | JSON hash chain (`data/ledger.json`) |

---

## Setup Instructions

### Prerequisites

- **Python 3.10 or newer**
- `pip` (Python package manager)
- A modern web browser

### Install and run

1. Open a terminal in this project folder:

```bash
cd securedoc_chain_prototype
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Start the application:

```bash
streamlit run app.py
```

4. Open the URL shown in the terminal (usually **`http://localhost:8501`**).

### Windows shortcut

Double-click **`START_WINDOWS.bat`** to install dependencies and launch the app.

### Reset demo data

Use the **♻️ Reset demo** button in the sidebar to clear all documents, encrypted files, and ledger events.

---

## Quick Demo Flow (5 minutes)

| Step | Identity | Action |
|------|----------|--------|
| 1 | Owner (`Cryptographiccollective`) | **Upload & Protect** — upload a file, review the content scan, encrypt and register |
| 2 | Owner | **Grant Access** — share with `Team4` (try **1 hour** expiry) |
| 3 | Owner | **Verify Authenticity** — show the QR fingerprint |
| 4 | Recipient (`Team4`) | Sidebar → **👤 Team4** → **Open Shared File** → decrypt and download access receipt |
| 5 | Owner | **Simulate Attack** — tamper with ciphertext |
| 6 | Recipient (`Team4`) | Try opening again — **blocked** (hash mismatch) |
| 7 | Anyone | **Document History** + **Audit Ledger** → export JSON evidence |

Full judge script: see [`JUDGE_DEMO_SCRIPT.md`](JUDGE_DEMO_SCRIPT.md).

---

## Architecture

```text
User Browser
    |
    v
Streamlit Application
    |-- Identity & access control (grant / revoke / expiry)
    |-- Content classifier (safe / warn / block / redact)
    |-- Classification policy acknowledgment
    |-- SHA-256 integrity verification
    |-- Fernet authenticated encryption
    |
    +--> Encrypted off-chain vault:  data/encrypted_files/
    |
    +--> Tamper-evident ledger:       data/ledger.json
         (each block links to the previous block hash)
```

**Design principle:** confidential content never goes on-chain. Only hashes, permissions, and security events are anchored — the same pattern used in production document-vault and healthcare blockchain architectures.

---

## Team Members

**Team name:** Cryptographic Collective

| Name | Role |
|------|------|
| **Olamilekan John Olowolagba** | Team member |
| **Lakshana Kugarai** | Team member |
| **Apsara GC** | Team member |
| **Chukwudi Aninweze** | Team member |

---

## Important Notes

### Prototype scope (honest limitations)

This build is optimised for a **reliable offline hackathon demo**. It is not production-ready. In a real deployment you would add:

- Hardware Security Module (HSM) or cloud KMS for key management
- Enterprise identity (Azure AD, Okta) instead of text-based personas
- Deployed smart contracts on a permissioned blockchain or testnet
- Object storage (S3, Azure Blob, IPFS) instead of local files
- Multi-factor authentication and formal security review

### Content classifier

- Works best on **`.txt`**, **`.md`**, **`.csv`**, and **`.docx`** files.
- **Redacted** documents are stored as plain text; downloads use a `_redacted.txt` filename.
- Policy actions (**safe / warn / block / redact**) are logged with explainable reasons on the audit ledger.

### Security reminder

Do not commit `data/master.key` or real sensitive documents to public repositories. The `data/` folder contains local demo keys and encrypted files.

### Project files

| File | Purpose |
|------|---------|
| `app.py` | Main Streamlit application |
| `content_classifier.py` | PII and sensitive-content detection engine |
| `JUDGE_DEMO_SCRIPT.md` | Spoken pitch and Q&A for judges |
| `requirements.txt` | Python dependencies |
| `START_WINDOWS.bat` | One-click Windows launcher |

---

## Licence & context

Developed as a **Cybersecurity Hackathon** submission on the topic of **Secure Document Sharing**.

**Cryptographic Collective** — *proving that secure sharing is not just encryption — it is control, detection, and evidence.*
