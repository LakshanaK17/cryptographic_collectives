# cryptographic_collectives
Cyber Defence Innovation Hackathon 2026

**Team Name:** Cryptographic Collectives
---

## Team Information

### Team 12 – Cryptographic Collectives

| Team Member                |
| -------------------------- |
| Chukwudi Aninweze          |
| Apsara G C                 |
| Lakshana Kurgaraj          |
| Olamilekan John Olowolagba |

---
---

## Overview

SecureDoc Chain is a secure document sharing prototype designed to protect sensitive files through encryption, integrity verification, access control, and tamper-evident auditing.

The system demonstrates how organizations can securely share confidential documents while maintaining transparency, authenticity, and accountability. It combines modern cryptographic techniques with a blockchain-inspired audit ledger to create a secure and trustworthy document management workflow.

---

## Problem Statement

Organizations frequently exchange sensitive documents such as contracts, reports, research papers, legal records, and financial information.

Traditional file-sharing solutions face several challenges:

* Unauthorized access to confidential documents
* Document tampering and integrity issues
* Lack of transparent audit trails
* Difficulty tracking who accessed or modified files
* Insufficient proof of authenticity

SecureDoc Chain addresses these challenges by providing encrypted storage, integrity verification, permission management, and immutable-style audit logging.

---

## Key Features

### Secure Encryption

* AES-compatible authenticated encryption using Fernet
* Confidential document storage
* Secure decryption for authorized users only

### Integrity Verification

* SHA-256 hashing for document fingerprinting
* Automatic detection of unauthorized modifications
* Authenticity verification before access

### Access Control

* Owner-controlled permission management
* Grant and revoke document access
* Role-based user simulation

### Tamper-Evident Audit Trail

* Blockchain-inspired chained ledger
* Previous-hash linking between blocks
* Complete record of document activities

### Threat Simulation

* Demonstrates real-world tampering attacks
* Detects modified encrypted files
* Prevents access to compromised documents

### Secure Off-Chain Storage

* Encrypted files stored outside the ledger
* Only metadata and fingerprints recorded
* Improved privacy and scalability

---

## Technology Stack

### Frontend

* Streamlit

### Backend

* Python 3.10+

### Security & Cryptography

* Fernet Encryption (AES-compatible authenticated encryption)
* SHA-256 Hashing

### Storage

* Local encrypted file vault
* JSON-based blockchain-style ledger

### Development Tools

* Git
* GitHub

---

## System Architecture

```text
User Browser
      |
      v
+--------------------+
| Streamlit Frontend |
+--------------------+
      |
      v
+----------------------------+
| Security Processing Layer  |
| - Access Control           |
| - SHA-256 Verification     |
| - Fernet Encryption        |
+----------------------------+
      |
      +------------------------+
      |                        |
      v                        v

Encrypted Vault         Blockchain Audit Ledger
(data/encrypted_files)  (data/ledger.json)

```

---

## How It Works

### Step 1: Upload

The document owner uploads a file into the system.

### Step 2: Encrypt

The file is encrypted using Fernet authenticated encryption.

### Step 3: Register

A SHA-256 fingerprint is generated and recorded in the blockchain-style ledger.

### Step 4: Share

The owner grants access to authorized users.

### Step 5: Verify

Recipients access the document only after successful integrity verification.

### Step 6: Audit

Every action is permanently logged into the chained ledger.

---

## Installation & Setup

### Prerequisites

* Python 3.10 or newer
* Git

### Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/SecureDoc-Chain.git

cd SecureDoc-Chain
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Run Application

```bash
streamlit run app.py
```

### Access Application

Open your browser and visit:

```text
http://localhost:8501
```

---

## Hackathon Demonstration Flow

### 1. Login as Owner

Select:

```text
CryptographicCollective
```

### 2. Upload Document

Upload a PDF or text file and click:

```text
Encrypt and Register
```

### 3. Share Access

Grant access to:

```text
Team4
```

### 4. Recipient Verification

Switch identity to:

```text
Team4
```

Open the document and verify successful decryption.

### 5. Simulate Attack

Return to:

```text
CryptographicCollective
```

Use the Threat Simulation module to tamper with the encrypted file.

### 6. Detect Tampering

Switch back to:

```text
Team4
```

Attempt to access the document again.

The system blocks access because the document fingerprint no longer matches the registered SHA-256 hash.

### 7. Show Audit Evidence

Open Blockchain Audit and demonstrate how all actions are recorded in linked blocks.

---

## Security Design

The actual document content is **never stored on-chain**.

Only:

* Document fingerprints
* Access permissions
* Audit events

are recorded in the ledger.

This architecture reflects real-world secure document-sharing systems by minimizing data exposure while preserving integrity and accountability.

---

## Project Structure

```text
SecureDoc-Chain/
│
├── app.py
├── requirements.txt
├── README.md
│
├── data/
│   ├── encrypted_files/
│   └── ledger.json
│
└── assets/
```

---

## Future Improvements

* Smart contract deployment on Ethereum Testnet
* IPFS integration for decentralized storage
* Multi-Factor Authentication (MFA)
* Enterprise Single Sign-On (SSO)
* Decentralized Identity (DID)
* Cloud Key Management Services (KMS)
* Advanced Role-Based Access Control (RBAC)
* Security auditing and penetration testing


## Project Status

Hackathon Prototype – Developed for Cyber Defence Hackathon 2026.

This project demonstrates the practical application of cryptography, integrity verification, secure sharing, and blockchain-inspired auditing in a lightweight proof-of-concept system.

---

## License

This project is developed for educational and hackathon purposes.
