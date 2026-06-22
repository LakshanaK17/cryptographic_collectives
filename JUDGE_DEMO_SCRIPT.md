# Judge Pitch and Demonstration Script

## 30-second opening

“SecureDoc Chain protects sensitive documents against unauthorised access, hidden modification and weak accountability. The file is encrypted and stored off-chain, while its SHA-256 fingerprint, access permissions and security events are placed in a tamper-evident blockchain-style ledger. We go further than a typical encrypt-and-share demo: time-bound access, classification policies, forensic access receipts, and QR fingerprint verification — the same controls enterprises need for legal, healthcare, and financial document sharing.”

## Demonstration sequence

### 1. Protect the document
- Identity: Cryptographiccollective
- Upload a document.
- Select “Highly Confidential”.
- Encrypt and register it.
- Point out the document ID, SHA-256 fingerprint and block hash.

### 2. Grant controlled, time-bound access
- Grant Team4 access with **1 hour (demo)** expiry.
- Explain: “In production this mirrors contractor NDAs — access ends automatically without someone remembering to revoke it.”

### 3. Show portable verification
- Open **Verify Integrity**.
- Display the **QR fingerprint** on screen.
- Say: “An auditor can scan this QR on a printed copy months later and confirm it matches the ledger — no login required.”

### 4. Prove authorised access with forensic proof
- Change identity to Team4.
- Open the shared file.
- Acknowledge the classification policy (logged to ledger).
- Show ciphertext integrity check before decryption.
- Download the verified document **and** the **access receipt JSON**.
- Say: “This receipt references the exact ledger block — undeniable proof of who opened what and when.”

### 5. Simulate an attack
- Change identity to Cryptographiccollective.
- Use Attack Test to alter one encrypted byte.
- Change identity to Team4 and attempt access again.
- Show that the system detects the changed hash and blocks decryption.

### 6. Show forensic evidence
- Open **Chain of Custody** for the document — full lifecycle in one view.
- Open **Activity Log** — chained blocks for registration, permission, access and attack events.
- Export the ledger as JSON.

## Strong closing statement

“Our prototype applies zero-trust principles: access is explicitly granted and can expire automatically, data stays encrypted, every file is verified before use, and every security-relevant action leaves tamper-evident evidence — including downloadable forensic receipts. The same design protects university research, legal records, healthcare files, financial reports and government documents. We built it to be demo-ready today and architecturally honest about what production would require.”

## Anticipated judge questions

**Q: Why not store the file on-chain?**
A: Blockchains are public and expensive for large files. We store only hashes and events — the industry-standard pattern.

**Q: Is this really a blockchain?**
A: It is a tamper-evident hash-chained ledger. Production would deploy the same event model to Hyperledger Fabric or a smart contract; the security properties we demonstrate are identical.

**Q: What if someone steals the master key?**
A: In production the key lives in an HSM or KMS. We document that limitation openly — this prototype optimises for a reliable live demo.

**Q: How is this different from Google Drive sharing?**
A: Drive does not give you cryptographic integrity verification before decrypt, immutable audit evidence, time-bound cryptographic policy enforcement, or independent hash verification with QR fingerprints.
