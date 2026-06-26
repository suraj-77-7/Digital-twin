# 🏥 Patient Digital Twin — RSA Encryption & Key Extraction

A secure healthcare data system that creates **digital replicas** of patient vital signs, protects all sensitive medical data using **2048-bit RSA public-key cryptography**, generates **digitally signed audit trails**, and persists encrypted records to **JSON files** — mirroring real-world HIPAA-compliant medical data systems.

---

## 📋 Table of Contents

- [What is a Digital Twin?](#-what-is-a-digital-twin)
- [What Does This Project Do?](#-what-does-this-project-do)
- [How RSA Encryption Works](#-how-rsa-encryption-works)
- [What is Key Extraction?](#-what-is-key-extraction)
- [Project Structure](#-project-structure)
- [How to Run](#-how-to-run)
- [Expected Output](#-expected-output)
- [Files Generated After Running](#-files-generated-after-running)
- [Code Architecture Deep Dive](#-code-architecture-deep-dive)
- [Before vs After Comparison](#-before-vs-after-comparison)
- [Security Considerations](#-security-considerations)
- [Technologies Used](#-technologies-used)

---

## 🏥 What is a Digital Twin?

A **Digital Twin** is a virtual representation of a real-world physical entity — updated in real time with data from sensors and measurements.

In healthcare, a **Patient Digital Twin** is a structured digital replica of a patient that includes:
- **Demographic information** (name, age, ID)
- **Vital signs** (heart rate, blood pressure, temperature, SpO₂, respiratory rate)
- **Historical data** (timestamps, trends, previous readings)

**Why is this important?**
- Enables **remote patient monitoring** (doctors can check vitals from anywhere)
- Powers **automated alert systems** (instant notification when vitals become critical)
- Creates a **complete audit trail** (every change is recorded and verifiable)
- Supports **predictive analytics** (AI models can predict health deterioration)

In this project, we create a Digital Twin system focused on **secure storage and monitoring** of patient vital signs using RSA encryption.

---

## 🎯 What Does This Project Do?

This project consists of **three Python programs** that work together:

| Code | File | Purpose |
|------|------|---------|
| **Code 1** | `patient_data.py` | Stores patient vitals with RSA encryption + extracts keys to PEM files |
| **Code 2** | `monitor_vitals.py` | Monitors 5 vital signs against clinical thresholds + RSA-signs alerts |
| **Code 3** | `save_patient.py` | Full encrypted data pipeline: encrypt → save JSON → load → decrypt |

### Key Features Across All Three Codes:
- ✅ **2048-bit RSA Key Pair Generation** — Industry-standard asymmetric encryption
- ✅ **RSA Encryption & Decryption** — Patient vitals encrypted with public key, decrypted with private key
- ✅ **Key Extraction to PEM Files** — Keys exported to standard `.pem` format for persistence
- ✅ **RSA Digital Signing** — Alerts signed with SHA-256 for tamper-proof audit trails
- ✅ **Signature Verification** — Proves signed data has not been altered
- ✅ **JSON File Persistence** — Encrypted records saved to disk for long-term storage
- ✅ **Clinical Threshold Evaluation** — Based on AHA and WHO medical guidelines
- ✅ **OOP Design** — Classes, dataclasses, type hints, docstrings
- ✅ **Detailed Inline Documentation** — Every function and class thoroughly explained

---

## 🔐 How RSA Encryption Works

RSA (Rivest–Shamir–Adleman) is an **asymmetric encryption** algorithm — it uses TWO different but mathematically linked keys:

### The Two Keys

| Key | Who Has It | What It Does | Analogy |
|-----|-----------|-------------|---------|
| **Public Key** | Everyone (safe to share) | **Encrypts** data / **Verifies** signatures | Like an open mailbox slot — anyone can put mail in |
| **Private Key** | Only the owner (KEEP SECRET) | **Decrypts** data / **Creates** signatures | Like the mailbox key — only you can take mail out |

### The Six Cryptographic Operations Used in This Project

```
┌─────────────────────────────────────────────────────────────────┐
│  OPERATION          │  FUNCTION CALL                │  USED IN │
├─────────────────────┼──────────────────────────────┼──────────┤
│  1. Key Generation  │  rsa.newkeys(2048)           │  All 3   │
│  2. Encryption      │  rsa.encrypt(data, pub_key)  │  1 & 3   │
│  3. Decryption      │  rsa.decrypt(data, priv_key) │  1 & 3   │
│  4. Key Extraction  │  key.save_pkcs1() → .pem     │  All 3   │
│  5. Digital Signing │  rsa.sign(msg, priv, 'SHA-256')│ 2      │
│  6. Verification    │  rsa.verify(msg, sig, pub)   │  2       │
└─────────────────────────────────────────────────────────────────┘
```

### RSA Encryption Flow (Codes 1 & 3)

```
Plaintext ("72 bpm")
    │
    ▼
┌─────────────────────────────────┐
│  rsa.encrypt(data, public_key)  │  ← Uses PUBLIC key
│  Applies PKCS#1 v1.5 padding   │
│  Computes: cipher = msg^e mod n │
└─────────────────────────────────┘
    │
    ▼
Ciphertext (256 random-looking bytes)
    │
    ▼
┌──────────────────────────────────┐
│  rsa.decrypt(cipher, private_key)│  ← Uses PRIVATE key
│  Computes: msg = cipher^d mod n  │
│  Strips PKCS#1 padding           │
└──────────────────────────────────┘
    │
    ▼
Plaintext recovered ("72 bpm") ✓
```

### RSA Digital Signing Flow (Code 2)

```
Alert message ("PATIENT=Jane | VITAL=BP | STATUS=HIGH")
    │
    ▼
┌──────────────────────────────────────┐
│  rsa.sign(msg, private_key, 'SHA-256')│  ← Uses PRIVATE key
│  1. SHA-256 hash of message           │
│  2. Encrypt hash with private key     │
│  Result = digital signature           │
└──────────────────────────────────────┘
    │
    ▼
Signature (256 bytes) + Original message stored together
    │
    ▼
┌──────────────────────────────────┐
│  rsa.verify(msg, sig, public_key)│  ← Uses PUBLIC key
│  1. Re-hash the message          │
│  2. Decrypt signature → old hash │
│  3. Compare: match = authentic   │
└──────────────────────────────────┘
    │
    ▼
✓ Verified (or ✗ VerificationError if tampered)
```

### Encryption vs Signing — Key Difference

| | **Encryption** (Code 1 & 3) | **Signing** (Code 2) |
|---|---|---|
| **Goal** | HIDE data from unauthorized readers | PROVE data is authentic & untampered |
| **Encrypts with** | Public key | Private key |
| **Decrypts/Verifies with** | Private key | Public key |
| **Protects** | Confidentiality | Integrity & Authenticity |
| **Example** | Hide "72 bpm" so only authorized staff can read it | Prove this alert was really generated by the monitoring system |

---

## 🔑 What is Key Extraction?

**Key Extraction** means saving the RSA key pair from program memory to files on disk in **PEM format** — the industry standard for storing cryptographic keys.

### PEM Format Explained

PEM (Privacy-Enhanced Mail) files look like this:

```
-----BEGIN RSA PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
(Base64-encoded ASN.1 DER binary key data)
...
-----END RSA PUBLIC KEY-----
```

- The header/footer lines identify the key type
- The body is Base64-encoded binary data (ASN.1 DER format)
- PKCS#1 defines the mathematical structure of the key components

### Why Extract Keys?

| Reason | Explanation |
|--------|-------------|
| **Persistence** | Keys survive program restarts — no re-generation needed on each run |
| **Distribution** | Public key can be copied to other machines that need to encrypt data |
| **Backup** | Private key can be backed up to a secure vault |
| **Interoperability** | PEM files work with OpenSSL, Java, Node.js, Go, .NET, etc. |
| **Key Rotation** | Old keys archived, new keys generated when security policy requires |

### Key Files Generated by This Project

| File | Key Type | Who Gets It | Purpose |
|------|----------|------------|---------|
| `public_key.pem` | Public | Data entry terminals | Encrypt patient vitals |
| `private_key.pem` | Private | **RESTRICTED — decryption service only** | Decrypt patient vitals |
| `hospital_pub.pem` | Public | All hospital systems | Encrypt records for storage |
| `hospital_priv.pem` | Private | **RESTRICTED — authorized staff only** | Decrypt stored records |
| `signing_pub.pem` | Public | Auditors, regulators | Verify alert authenticity |
| `signing_priv.pem` | Private | **RESTRICTED — monitoring system only** | Sign alert events |

---

## 📁 Project Structure

```
digital-twin-project/
├── patient_data.py        ← Code 1: RSA encryption + key extraction
├── monitor_vitals.py      ← Code 2: Vital monitoring + RSA signing
├── save_patient.py        ← Code 3: Encrypted JSON storage pipeline
├── README.md              ← This documentation file
│
│   (Generated after running the codes:)
├── public_key.pem         ← RSA public key (Code 1)
├── private_key.pem        ← RSA private key (Code 1)
├── hospital_pub.pem       ← Hospital public key (Code 3)
├── hospital_priv.pem      ← Hospital private key (Code 3)
├── signing_pub.pem        ← Signing public key (Code 2)
├── signing_priv.pem       ← Signing private key (Code 2)
├── audit_log.log          ← RSA-signed audit trail (Code 2)
├── patient_PT-001.json    ← Encrypted patient record (Code 3)
├── patient_PT-002.json    ← Encrypted patient record (Code 3)
├── patient_PT-003.json    ← Encrypted patient record (Code 3)
└── master_index.json      ← EMR record index (Code 3)
```

---

## 🚀 How to Run

### Prerequisites

- **Python 3.6 or higher** installed on your system
- **pip** (Python package manager — comes with Python)

### Step 1: Install the RSA Library

```bash
pip install rsa
```

> **Note:** The `rsa` library is the **only external dependency**. All other imports (`json`, `os`, `base64`, `datetime`, `dataclasses`, `typing`) are Python built-in modules.

### Step 2: Save the Python Files

Save all three Python files in **one folder**:
- `patient_data.py` — Code 1
- `monitor_vitals.py` — Code 2
- `save_patient.py` — Code 3

### Step 3: Run Each Code

Open a terminal/command prompt, navigate to your project folder, and run:

**Windows:**
```bash
python patient_data.py
python monitor_vitals.py
python save_patient.py
```

**macOS / Linux:**
```bash
python3 patient_data.py
python3 monitor_vitals.py
python3 save_patient.py
```

### Step 4: Check Generated Files

After running all three codes, check your folder — you'll see new `.pem`, `.json`, and `.log` files created by the programs.

> ⚠️ **Important:** Key generation (`rsa.newkeys(2048)`) takes **1-5 seconds** per call. This is normal — finding large prime numbers is computationally intensive.

---

## 🖥️ Expected Output

### Code 1 — patient_data.py

```
════════════════════════════════════════════════════════════
  PATIENT DIGITAL TWIN — DATA STORAGE SYSTEM (Code 1)
  RSA Encryption & Key Extraction Demo
════════════════════════════════════════════════════════════

[STEP 1] Creating patient and generating RSA keys...
  [KEY GEN] Generating 2048-bit RSA key pair...
  [KEY GEN] ✓ Key pair generated successfully!
  ✓ Patient record initialized.

[STEP 2] Encrypting and storing vital signs...
  [ENCRYPT] Heart Rate                → encrypted (256 bytes)
  [ENCRYPT] Blood Pressure            → encrypted (256 bytes)
  [ENCRYPT] Body Temperature          → encrypted (256 bytes)
  [ENCRYPT] Oxygen Saturation         → encrypted (256 bytes)
  [ENCRYPT] Respiratory Rate          → encrypted (256 bytes)

[STEP 3] Extracting RSA keys to .pem files...
  [KEY EXTRACT] Public  key saved → 'public_key.pem'
  [KEY EXTRACT] Private key saved → 'private_key.pem'
  [KEY EXTRACT] ✓ Keys extracted to disk successfully!
  [KEY EXTRACT] ⚠ NEVER share 'private_key.pem' — keep it secret!

[STEP 4] Displaying encrypted patient record...

════════════════════════════════════════════════════════════
  PATIENT DIGITAL TWIN — RECORD SUMMARY
════════════════════════════════════════════════════════════
  Patient ID  : PT-001
  Name        : John Doe
  Age         : 45 years
  Recorded At : 2025-06-25 10:30:22
────────────────────────────────────────────────────────────
  VITAL SIGNS (Encrypted Storage + Decrypted View)
────────────────────────────────────────────────────────────
  Heart Rate
    Encrypted : mT9xQkLpZr2Wn8vY4sJdFe1aHcBgOu7X...
    Decrypted : 72 bpm

  Blood Pressure
    Encrypted : Kw3RtNqAe6mPdLsVj9CfYb0ZiGhUxMoT...
    Decrypted : 120/80 mmHg

  Body Temperature
    Encrypted : pB7yDkSlQn4Wc2JzXv5rMaEgFuHiOt8R...
    Decrypted : 37.2°C

  Oxygen Saturation
    Encrypted : eG1mAr9NkPxWvLqBd6YsZt3FcJhUiOw4...
    Decrypted : 98%

  Respiratory Rate
    Encrypted : nL4cVzQpRs8mDjXeKt2FbYaGoWhUiA7N...
    Decrypted : 16 breaths/min

════════════════════════════════════════════════════════════
✓ Code 1 completed successfully!
  → Two PEM key files created in your folder:
    • public_key.pem  (share freely)
    • private_key.pem (KEEP SECRET)
  → All vitals encrypted with 2048-bit RSA
  → Decryption verified for all vital signs
════════════════════════════════════════════════════════════
```

### Code 2 — monitor_vitals.py (abbreviated)

```
════════════════════════════════════════════════════════════════
  PATIENT DIGITAL TWIN — VITAL SIGN MONITOR (Code 2)
  RSA Digital Signing & Audit Trail Demo
════════════════════════════════════════════════════════════════

[INIT] Setting up RSA audit logger...
  [AUDIT] Generating RSA signing keys (2048-bit)...
  [AUDIT] ✓ Signing key pair ready.

[MONITOR] Starting patient monitoring rounds...

═════════════════════════════════════════════════════════════════
  MONITORING: John Doe
═════════════════════════════════════════════════════════════════
  ✓  Heart Rate           : 72 bpm              → NORMAL
  ✓  Blood Pressure       : 120/80 mmHg         → NORMAL
  ✓  Body Temperature     : 37.1°C              → NORMAL
  ✓  Oxygen Saturation    : 98%                 → NORMAL
  ✓  Respiratory Rate     : 16 breaths/min      → NORMAL

  ✅  OVERALL STATUS: All vitals NORMAL — Patient stable.

═════════════════════════════════════════════════════════════════
  MONITORING: Jane Smith
═════════════════════════════════════════════════════════════════
  ✓  Heart Rate           : 75 bpm              → NORMAL
  ✗  Blood Pressure       : 155/98 mmHg         → HIGH (Stage 2)
  ✗  Body Temperature     : 38.5°C              → HIGH FEVER
  ⚠  Oxygen Saturation    : 91%                 → LOW (Mild Hypoxemia)
  ⚠  Respiratory Rate     : 24 breaths/min      → ELEVATED

  🚨  OVERALL STATUS: ABNORMAL vitals detected!
      Alert has been RSA-signed and logged to audit trail.

  [VERIFY] Verifying all signed audit entries...
  Entry 01: ✓ AUTHENTIC
  Entry 02: ✓ AUTHENTIC
  ...

  [KEY EXTRACT] Signing public  key → 'signing_pub.pem'
  [KEY EXTRACT] Signing private key → 'signing_priv.pem'
  [KEY EXTRACT] ✓ Signing keys extracted to disk!

  [LOG] ✓ Audit log saved to 'audit_log.log'
```

### Code 3 — save_patient.py (abbreviated)

```
════════════════════════════════════════════════════════════════
  PATIENT DIGITAL TWIN — ENCRYPTED FILE STORAGE (Code 3)
  RSA Encryption + JSON Persistence + Key Management
════════════════════════════════════════════════════════════════

[STEP 1] RSA Key Management...
  [KEY MGR] Generating 2048-bit RSA key pair...
  [KEY MGR] ✓ Public  key extracted → hospital_pub.pem
  [KEY MGR] ✓ Private key extracted → hospital_priv.pem

[STEP 2] Creating and encrypting patient records...
  ── Patient: John Doe (PT-001) ──
  [ENCRYPT] Heart Rate               → 256 bytes ciphertext
  [ENCRYPT] Blood Pressure           → 256 bytes ciphertext
  ...
  [SAVE] ✓ Record saved → 'patient_PT-001.json'

[STEP 4] Loading and decrypting all saved records...
════════════════════════════════════════════════════════════
  DECRYPTED PATIENT RECORD
════════════════════════════════════════════════════════════
  Patient ID  : PT-001
  Name        : John Doe
  Heart Rate               : 72 bpm
  Blood Pressure           : 120/80 mmHg
  ...
════════════════════════════════════════════════════════════

✓ Code 3 completed successfully!
  → Full round-trip verified: encrypt → save → load → decrypt ✓
```

---

## 📂 Files Generated After Running

| File | Created By | Contents | Sensitivity |
|------|-----------|----------|-------------|
| `public_key.pem` | Code 1 | RSA public key — used to encrypt | ✅ Safe to share |
| `private_key.pem` | Code 1 | RSA private key — used to decrypt | 🔴 **NEVER share** |
| `signing_pub.pem` | Code 2 | RSA public key — used to verify signatures | ✅ Safe to share |
| `signing_priv.pem` | Code 2 | RSA private key — used to create signatures | 🔴 **NEVER share** |
| `audit_log.log` | Code 2 | RSA-signed monitoring alerts with verification status | ⚠️ Sensitive |
| `hospital_pub.pem` | Code 3 | Hospital RSA public key | ✅ Safe to share |
| `hospital_priv.pem` | Code 3 | Hospital RSA private key | 🔴 **NEVER share** |
| `patient_PT-001.json` | Code 3 | Encrypted patient record (vitals as Base64 ciphertext) | ⚠️ Encrypted |
| `patient_PT-002.json` | Code 3 | Encrypted patient record | ⚠️ Encrypted |
| `patient_PT-003.json` | Code 3 | Encrypted patient record | ⚠️ Encrypted |
| `master_index.json` | Code 3 | Index listing all patient record files | ⚠️ Contains metadata |

---

## 🏗️ Code Architecture Deep Dive

### Code 1 — `patient_data.py`

**Purpose:** Demonstrates RSA encryption of individual vital signs and key extraction.

```
Patient Class
├── __init__()        → Generate 2048-bit RSA key pair
├── add_vital()       → RSA-encrypt a single vital sign value
├── extract_keys()    → Save public/private keys to PEM files
└── show_info()       → Display encrypted + decrypted vitals side-by-side
```

**Key Concepts Demonstrated:**
- RSA key pair generation (`rsa.newkeys(2048)`)
- Per-vital encryption (`rsa.encrypt()`)
- Per-vital decryption (`rsa.decrypt()`)
- Key extraction to PEM format (`save_pkcs1()`)
- PKCS#1 v1.5 padding (automatic, applied by `rsa.encrypt()`)

---

### Code 2 — `monitor_vitals.py`

**Purpose:** Evaluates patient vitals against medical thresholds and creates RSA-signed audit trails.

```
VitalReading (dataclass)      → Structured patient vital data
├── evaluate_heart_rate()     → AHA threshold classification
├── evaluate_blood_pressure() → AHA 2017 guideline classification
├── evaluate_temperature()    → Clinical range classification
├── evaluate_oxygen()         → WHO SpO2 classification
└── evaluate_respiratory()    → Clinical range classification

AuditLogger
├── __init__()                → Generate RSA signing key pair
├── sign_alert()              → Create RSA-signed audit entry
├── verify_all()              → Verify all signatures (tamper detection)
├── extract_signing_keys()    → Save signing keys to PEM files
└── save_log()                → Write audit trail to .log file

VitalMonitor
├── __init__()                → Initialize with AuditLogger
└── monitor()                 → Run all 5 checks, sign abnormal findings
```

**Key Concepts Demonstrated:**
- RSA digital signing (`rsa.sign()` with SHA-256)
- Signature verification (`rsa.verify()`)
- Difference between encryption (hiding data) vs signing (proving authenticity)
- Clinical threshold evaluation with severity classification
- Tamper-proof audit logging

---

### Code 3 — `save_patient.py`

**Purpose:** Complete encrypted data pipeline with file persistence and key management.

```
RSAKeyManager
├── __init__()            → Set PEM file paths
├── generate_and_save()   → Generate keys + extract to PEM files
├── load_keys()           → Load existing keys from PEM files
└── get_or_create()       → Auto-load or auto-generate keys

PatientRecord
├── __init__()            → Link to RSAKeyManager
├── add_vitals()          → RSA encrypt + Base64 encode vitals
├── save_to_json()        → Write encrypted record to JSON file
└── show_encrypted()      → Display ciphertext preview

load_and_decrypt()        → Load JSON + Base64 decode + RSA decrypt
build_master_index()      → Create EMR index file
```

**Key Concepts Demonstrated:**
- Key persistence across sessions (load from PEM if exists)
- Base64 encoding necessity (binary → text for JSON compatibility)
- Full round-trip: encrypt → save → load → decrypt
- Multi-patient database with master index

---

## 📊 Before vs After Comparison

| Feature | ❌ Original Version | ✅ Improved Version (This Project) |
|---------|-------------------|-----------------------------------|
| **Data Storage** | Plain text variables | RSA-encrypted ciphertext + JSON files |
| **Security** | None — anyone can read vitals | 2048-bit RSA PKCS#1 v1.5 encryption |
| **Key Management** | No keys — no access control | Public/Private PEM key files with extraction |
| **Vitals Monitored** | Heart Rate, Blood Pressure only | HR, BP, Temperature, SpO₂, Respiratory Rate |
| **Alert System** | Simple NORMAL / HIGH / LOW print | NORMAL / ELEVATED / WARNING / CRITICAL with RSA-signed audit logs |
| **Clinical Thresholds** | Basic numeric comparisons | AHA 2017 guidelines for BP, WHO for SpO₂ |
| **Audit Trail** | None | RSA-signed + SHA-256 verified audit log |
| **File Output** | Single plain-text JSON file | Per-patient encrypted JSON + master index + signed .log |
| **Code Architecture** | Flat functions and simple class | OOP with dataclasses, type hints, docstrings, separation of concerns |
| **Compliance** | Not compliant | Mirrors HIPAA audit trail + encryption-at-rest requirements |
| **Documentation** | Minimal comments | Extensive inline documentation explaining WHY, not just WHAT |

---

## 🛡️ Security Considerations

### Private Key Protection
- **NEVER** commit `*_priv.pem` or `private_key.pem` to Git
- **NEVER** share private key files via email, chat, or cloud storage
- In production: store private keys in HSM (Hardware Security Module) or cloud key vaults
- Add `*.pem` to your `.gitignore` file

### Encryption Strength
- **2048-bit RSA** is the NIST minimum recommendation (secure until ~2030)
- Each 2048-bit encryption produces **256 bytes** of ciphertext
- Breaking 2048-bit RSA with classical computers would take **millions of years**
- For extra security, the code can be modified to use 4096-bit keys

### HIPAA Alignment
This project demonstrates several HIPAA security requirements:
- **§ 164.312(a)(2)(iv)** — Encryption and decryption of ePHI
- **§ 164.312(b)** — Audit controls (RSA-signed audit trail)
- **§ 164.312(c)(1)** — Integrity controls (signature verification)
- **§ 164.312(e)(2)(ii)** — Encryption of ePHI in transit/at rest

> ⚠️ **Disclaimer:** This is an educational project. Production healthcare systems require additional security measures including access control, network security, audit logging infrastructure, and regulatory compliance certification.

---

## 🔧 Technologies Used

| Technology | Purpose | Type |
|-----------|---------|------|
| **Python 3.x** | Primary programming language | Core |
| **rsa** (PyPI) | RSA encryption, signing, key management | External library |
| **json** | Structured data serialization to files | Python built-in |
| **base64** | Binary-to-text encoding for JSON compatibility | Python built-in |
| **os** | File system operations | Python built-in |
| **datetime** | Timestamps for records and audit entries | Python built-in |
| **dataclasses** | Clean data structure definitions | Python built-in |
| **typing** | Type hints for function signatures | Python built-in |
| **RSA PKCS#1 v1.5** | Encryption padding standard | Cryptographic standard |
| **SHA-256** | Hashing algorithm for digital signatures | Cryptographic standard |
| **PEM format** | Key storage format | Industry standard |
| **Base64 / ASN.1 DER** | Key encoding formats | Industry standard |

---

## 👤 Author

Patient Digital Twin v2.0 — RSA Encryption & Key Extraction Project

Built with Python 3 • `pip install rsa` • Fully documented and ready to run
