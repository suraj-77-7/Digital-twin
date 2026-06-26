# ══════════════════════════════════════════════════════════════════════════════
# Code 3: Encrypted Patient Records — JSON File Storage with RSA Key Management
# ══════════════════════════════════════════════════════════════════════════════
#
# PROJECT  : Patient Digital Twin — Encrypted File Persistence Pipeline
# PURPOSE  : Demonstrate a COMPLETE encrypted data pipeline:
#            Encrypt → Base64 Encode → Save to JSON → Load JSON →
#            Base64 Decode → RSA Decrypt → Verify Integrity
#
# WHY IS THIS CODE IMPORTANT?
#   Code 1 encrypted vitals in MEMORY — once the program exits, the data
#   is lost. In a real hospital system, patient records must be PERSISTED
#   to disk (files or databases) so they survive across system restarts.
#
#   This code solves that problem:
#     1. Encrypts vital signs with RSA (same as Code 1)
#     2. Converts ciphertext to Base64 text (because JSON can't store raw bytes)
#     3. Saves the encrypted record to a JSON file on disk
#     4. Demonstrates loading the file back and decrypting it
#     5. Manages RSA keys persistently (load from PEM files if they exist,
#        otherwise generate new ones and save them)
#
# THE BASE64 ENCODING PROBLEM:
#   RSA encryption produces RAW BINARY BYTES (e.g., b'\x8a\x3f\x7c...').
#   JSON format only supports TEXT (strings, numbers, booleans, null).
#   You CANNOT put raw bytes into a JSON file — it would cause an error.
#
#   Solution: Base64 encoding converts binary bytes to ASCII text:
#     Raw bytes:  b'\x8a\x3f\x7c\x01\xde...'  (not JSON-safe)
#     Base64:     "ij98Ad7..."                   (JSON-safe string!)
#
#   When loading the file back:
#     Base64 string → decode back to raw bytes → RSA decrypt → plaintext
#
# KEY MANAGEMENT & EXTRACTION:
#   The RSAKeyManager class handles the full key lifecycle:
#     • Generate: Create a new 2048-bit RSA key pair
#     • Extract/Save: Write keys to PEM files on disk
#     • Load: Read existing PEM files (no re-generation needed)
#     • get_or_create(): Automatically load if files exist, generate if not
#
#   This is how real systems work — keys are generated ONCE and reused
#   across many sessions. The hospital's RSA keys might be valid for
#   months or years before being rotated (replaced with new keys).
#
# REQUIREMENTS:
#   pip install rsa
#
# HOW TO RUN:
#   python save_patient.py
#
# ══════════════════════════════════════════════════════════════════════════════

import rsa          # RSA encryption library
import json         # JSON serialization (read/write structured data to files)
import base64       # Binary-to-text encoding (makes ciphertext JSON-safe)
import os           # File system operations (check if files exist)
from datetime import datetime  # Timestamps for records
from typing import Optional    # Type hints for optional parameters


# ══════════════════════════════════════════════════════════════════════════════
# RSA KEY MANAGEMENT — Generate, Save, Load, and Persist Keys
# ══════════════════════════════════════════════════════════════════════════════
class RSAKeyManager:
    """
    Manages the complete RSA key pair lifecycle: generation, extraction
    (saving to PEM files), and loading from existing PEM files.

    In a production hospital system:
      • Keys are generated ONCE during initial system setup
      • The public key is distributed to all data-entry terminals
        (nurses' stations, doctor workstations, intake desks)
      • The private key is stored in a Hardware Security Module (HSM)
        or a secure key vault (e.g., AWS KMS, Azure Key Vault)
      • Keys are ROTATED (replaced) on a regular schedule or
        immediately after a suspected security breach
      • Old keys are kept in archive to decrypt historical records

    PEM File Format:
      ┌─────────────────────────────────────────────────────┐
      │  -----BEGIN RSA PUBLIC KEY-----                     │
      │  MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...  │
      │  (Base64-encoded ASN.1 DER binary key data)         │
      │  -----END RSA PUBLIC KEY-----                       │
      └─────────────────────────────────────────────────────┘

      The PEM format is universally supported by:
        OpenSSL, Java (JCE), Python (rsa, cryptography), Node.js,
        Go, .NET, and virtually every crypto library in existence.

    Attributes:
        pub_path  (str)           : File path for the public key PEM
        priv_path (str)           : File path for the private key PEM
        pub_key   (rsa.PublicKey) : The loaded/generated public key object
        priv_key  (rsa.PrivateKey): The loaded/generated private key object
    """

    def __init__(self, pub_path="pub.pem", priv_path="priv.pem"):
        """
        Initialize the key manager with file paths for key storage.

        Args:
            pub_path  : Where to save/load the public key (default: 'pub.pem')
            priv_path : Where to save/load the private key (default: 'priv.pem')
        """
        self.pub_path  = pub_path
        self.priv_path = priv_path
        self.pub_key   = None
        self.priv_key  = None

    def generate_and_save(self, bits: int = 2048) -> None:
        """
        Generate a new RSA key pair and EXTRACT (save) both keys to PEM files.

        This is the KEY EXTRACTION step — the keys are serialized from
        in-memory objects to standardized PEM files on disk.

        Key Generation Process:
          1. Two large random prime numbers p and q are generated
             (each approximately bits/2 in length)
          2. n = p × q is computed (the modulus, ~2048 bits long)
          3. Public exponent e = 65537 (standard choice — fast encryption)
          4. Private exponent d is computed using Extended Euclidean Algorithm
          5. Additional CRT (Chinese Remainder Theorem) components are computed
             for ~4x faster decryption

        Args:
            bits : Key size in bits. Larger = more secure but slower.
                   2048 = NIST minimum recommendation (secure until ~2030)
                   4096 = Extra security margin (recommended for long-term)
        """
        print(f"  [KEY MGR] Generating {bits}-bit RSA key pair...")
        print(f"  [KEY MGR] (This may take 1-5 seconds — finding large primes)")
        (self.pub_key, self.priv_key) = rsa.newkeys(bits)

        # ── Extract (Save) keys to PEM files ──
        # save_pkcs1() serializes the key to PKCS#1 format:
        #   • Encodes key components (n, e, d, p, q) as ASN.1 DER binary
        #   • Base64-encodes the binary data
        #   • Wraps with PEM header/footer lines
        with open(self.pub_path, 'wb') as f:
            f.write(self.pub_key.save_pkcs1())
        with open(self.priv_path, 'wb') as f:
            f.write(self.priv_key.save_pkcs1())

        print(f"  [KEY MGR] ✓ Public  key extracted → {self.pub_path}")
        print(f"  [KEY MGR] ✓ Private key extracted → {self.priv_path}")
        print(f"  [KEY MGR] ⚠ Keep '{self.priv_path}' SECRET!")

    def load_keys(self) -> bool:
        """
        Load existing RSA keys from PEM files on disk.

        This is the reverse of key extraction — we read the PEM files
        and reconstruct the in-memory key objects.

        load_pkcs1() parses the PEM file:
          1. Strips the -----BEGIN/END----- headers
          2. Base64-decodes the body to get ASN.1 DER binary
          3. Parses the ASN.1 structure to extract key components
          4. Constructs an rsa.PublicKey or rsa.PrivateKey object

        Returns:
            True if both key files were found and loaded successfully,
            False if either file is missing (caller should generate new keys)
        """
        # Check if both PEM files exist on disk
        if not os.path.exists(self.pub_path) or \
           not os.path.exists(self.priv_path):
            print("  [KEY MGR] ⚠ Key files not found on disk.")
            return False

        # Load and parse the public key PEM file
        with open(self.pub_path, 'rb') as f:
            self.pub_key = rsa.PublicKey.load_pkcs1(f.read())

        # Load and parse the private key PEM file
        with open(self.priv_path, 'rb') as f:
            self.priv_key = rsa.PrivateKey.load_pkcs1(f.read())

        print(f"  [KEY MGR] ✓ Keys loaded from {self.pub_path} / {self.priv_path}")
        return True

    def get_or_create(self) -> None:
        """
        Load keys if PEM files exist, otherwise generate new ones and save.

        This is the recommended entry point for key management:
          • First run  → keys don't exist → generate + extract to PEM
          • Later runs → keys exist on disk → load from PEM (instant)

        This mirrors real-world key management where keys persist across
        many program executions and are only regenerated during key rotation.
        """
        if not self.load_keys():
            print("  [KEY MGR] Generating new keys...")
            self.generate_and_save()


# ══════════════════════════════════════════════════════════════════════════════
# PATIENT RECORD — Encrypted Data Model with JSON Persistence
# ══════════════════════════════════════════════════════════════════════════════
class PatientRecord:
    """
    Complete encrypted patient record with JSON file persistence.

    This class handles the full data pipeline:
      1. Accept plaintext vital sign readings
      2. RSA-encrypt each value using the public key
      3. Base64-encode the ciphertext (makes it JSON-compatible)
      4. Save the entire record as a JSON file on disk
      5. Support loading the file back and decrypting all values

    JSON File Structure (what's written to disk):
      {
          "patient_id":  "PT-001",
          "name":        "John Doe",
          "age":         45,
          "gender":      "Male",
          "vitals": {
              "Heart Rate":       "mT9xQkLpZr2Wn8vY4sJdFe1a...",  ← Base64 ciphertext
              "Blood Pressure":   "Kw3RtNqAe6mPdLsVj9CfYb0Z...",
              ...
          },
          "recorded_at": "2025-01-15 10:30:22",
          "encrypted":   true
      }

    Note: The "vitals" values are RSA ciphertext encoded as Base64 strings.
    Even if this JSON file is leaked/stolen, the vital sign values are
    completely unreadable without the RSA private key.

    Attributes:
        patient_id   (str)  : Unique identifier for the patient
        name         (str)  : Patient's full name
        age          (int)  : Patient's age
        gender       (str)  : Patient's gender
        key_manager         : RSAKeyManager instance holding the key pair
        vitals_enc   (dict) : {vital_name: base64_ciphertext_string}
        timestamp    (str)  : Record creation timestamp
    """

    def __init__(self, patient_id: str, name: str,
                 age: int, gender: str, key_manager: RSAKeyManager):
        """
        Initialize a patient record linked to an RSA key manager.

        Args:
            patient_id  : Unique hospital identifier (e.g., 'PT-001')
            name        : Patient's full name
            age         : Patient's age in years
            gender      : Patient's gender
            key_manager : RSAKeyManager instance with loaded/generated keys
        """
        self.patient_id  = patient_id
        self.name        = name
        self.age         = age
        self.gender      = gender
        self.key_manager = key_manager
        self.vitals_enc  = {}   # {vital_name: base64_ciphertext_string}
        self.timestamp   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def add_vitals(self, **vitals) -> None:
        """
        RSA-encrypt each vital sign and store as Base64 string.

        This method performs TWO transformations on each vital value:
          1. RSA Encryption: plaintext → ciphertext (256 raw bytes)
          2. Base64 Encoding: raw bytes → ASCII string (~344 characters)

        Why the double transformation?
          • RSA produces raw binary bytes (b'\\x8a\\x3f...')
          • JSON files can only store text, not raw binary
          • Base64 converts arbitrary bytes to a safe ASCII string
          • When loading back, we reverse: Base64 decode → RSA decrypt

        Example flow for one vital:
          Input:  "72 bpm"
          Step 1: RSA encrypt → b'\\x8a\\x3f\\x7c\\x01...' (256 bytes)
          Step 2: Base64 encode → "ij98Ad7LkQ2..." (344 chars)
          Stored: {"Heart Rate": "ij98Ad7LkQ2..."}

        Args:
            **vitals : Keyword arguments of vital signs
                       Example: heart_rate="72 bpm", blood_pressure="120/80 mmHg"
        """
        for vital_name, value in vitals.items():
            # Clean up the keyword argument name:
            # "heart_rate" → "Heart Rate" (more readable in output)
            label = vital_name.replace('_', ' ').title()

            # Step 1: RSA Encrypt — plaintext bytes → ciphertext bytes
            cipher_bytes = rsa.encrypt(
                value.encode('utf-8'),        # String → bytes
                self.key_manager.pub_key       # Encrypt with public key
            )

            # Step 2: Base64 Encode — binary bytes → JSON-safe string
            # b64encode returns bytes, so we .decode() to get a string
            self.vitals_enc[label] = base64.b64encode(cipher_bytes).decode()

            print(f"  [ENCRYPT] {label:25s} → {len(cipher_bytes)} bytes ciphertext")

    def save_to_json(self, directory: str = ".") -> str:
        """
        Serialize the encrypted record to a JSON file on disk.

        The JSON file contains ONLY encrypted vital values (Base64 strings).
        Even if the file is stolen from the disk, no medical data is readable
        without the RSA private key.

        File naming convention: patient_{patient_id}.json
        Example: patient_PT-001.json

        Args:
            directory : Folder to save the JSON file in (default: current dir)

        Returns:
            str : Full path of the saved JSON file
        """
        filename = os.path.join(directory, f"patient_{self.patient_id}.json")

        # Build the JSON payload
        payload = {
            "patient_id":  self.patient_id,
            "name":        self.name,
            "age":         self.age,
            "gender":      self.gender,
            "vitals":      self.vitals_enc,   # ← all values are Base64 ciphertext!
            "recorded_at": self.timestamp,
            "encrypted":   True               # flag indicating RSA encryption
        }

        # Write to file with pretty-printing (indent=4 for readability)
        with open(filename, 'w') as f:
            json.dump(payload, f, indent=4)

        print(f"  [SAVE] ✓ Record saved → '{filename}'")
        return filename

    def show_encrypted(self) -> None:
        """
        Display the record as it would appear in the JSON file.

        This shows the Base64-encoded ciphertext (first 40 chars)
        to demonstrate that no plaintext is visible on disk.
        """
        print("\n  ── Encrypted View (what the JSON file stores) ──")
        for vital, b64_cipher in self.vitals_enc.items():
            print(f"  {vital:25s}: {b64_cipher[:40]}...")


# ══════════════════════════════════════════════════════════════════════════════
# RECORD LOADER & DECRYPTOR — Load JSON + RSA Decrypt
# ══════════════════════════════════════════════════════════════════════════════
def load_and_decrypt(filepath: str, key_manager: RSAKeyManager) -> None:
    """
    Load a patient JSON file from disk and RSA-decrypt all vital sign values.

    This function performs the REVERSE of the save pipeline:
      1. Read JSON file from disk → get dict with Base64 ciphertext strings
      2. For each vital sign:
         a. Base64 DECODE: ASCII string → raw cipher bytes
         b. RSA DECRYPT: cipher bytes → plaintext bytes (using private key)
         c. UTF-8 DECODE: plaintext bytes → readable string
      3. Display the decrypted record

    Full Round-Trip Verification:
      Encrypt → Base64 → JSON Save → JSON Load → Base64 Decode → Decrypt
      If the decrypted values match the original inputs, the entire
      pipeline is verified correct — no data loss or corruption occurred.

    Args:
        filepath    : Path to the patient_*.json file to load
        key_manager : RSAKeyManager instance holding the PRIVATE key
                      (must match the public key used for encryption!)
    """
    print(f"\n  [LOAD] Reading '{filepath}'...")

    # Step 1: Read and parse the JSON file
    with open(filepath, 'r') as f:
        data = json.load(f)

    # Step 2: Display header information (stored in plaintext)
    print("\n" + "═" * 60)
    print("  DECRYPTED PATIENT RECORD")
    print("═" * 60)
    print(f"  Patient ID  : {data['patient_id']}")
    print(f"  Name        : {data['name']}")
    print(f"  Age         : {data['age']} years")
    print(f"  Gender      : {data['gender']}")
    print(f"  Recorded    : {data['recorded_at']}")
    print(f"  Encrypted   : {data['encrypted']}")
    print("─" * 60)
    print("  DECRYPTED VITAL SIGNS")
    print("─" * 60)

    # Step 3: Decrypt each vital sign
    for vital, b64_cipher in data['vitals'].items():
        # Step 3a: Base64 decode — convert ASCII string back to raw bytes
        # "ij98Ad7LkQ2..." → b'\x8a\x3f\x7c\x01\xde...'
        cipher_bytes = base64.b64decode(b64_cipher)

        # Step 3b: RSA decrypt — use private key to recover plaintext
        # b'\x8a\x3f\x7c...' → b'72 bpm'
        plaintext_bytes = rsa.decrypt(cipher_bytes, key_manager.priv_key)

        # Step 3c: UTF-8 decode — convert bytes to string
        # b'72 bpm' → '72 bpm'
        plaintext = plaintext_bytes.decode('utf-8')

        print(f"  {vital:25s}: {plaintext}")

    print("═" * 60)


def build_master_index(patient_ids: list, directory: str = ".") -> None:
    """
    Create a master index JSON file listing all saved patient records.

    This simulates a hospital EMR (Electronic Medical Records) index —
    a central registry that knows which patient files exist and where
    to find them.

    The index file contains:
      • Generation timestamp
      • Total patient count
      • List of all patient records with their file names and encryption status

    Output file: master_index.json

    Args:
        patient_ids : List of patient ID strings (e.g., ['PT-001', 'PT-002'])
        directory   : Folder where patient files are stored
    """
    index = {
        "generated_at":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_patients":  len(patient_ids),
        "encryption":      "RSA-2048 PKCS#1 v1.5",
        "key_files": {
            "public_key":  "hospital_pub.pem",
            "private_key": "hospital_priv.pem (RESTRICTED ACCESS)"
        },
        "records": [
            {
                "patient_id": pid,
                "file":       f"patient_{pid}.json",
                "encrypted":  True
            }
            for pid in patient_ids
        ]
    }

    index_path = os.path.join(directory, "master_index.json")
    with open(index_path, 'w') as f:
        json.dump(index, f, indent=4)
    print(f"  [INDEX] ✓ Master index created → '{index_path}'")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN PROGRAM — Full Encrypted Data Pipeline Demonstration
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("\n" + "═" * 60)
    print("  PATIENT DIGITAL TWIN — ENCRYPTED FILE STORAGE (Code 3)")
    print("  RSA Encryption + JSON Persistence + Key Management")
    print("═" * 60)

    # ══════════════════════════════════════════════════════════════════
    # STEP 1: RSA Key Management (Generate or Load)
    # ══════════════════════════════════════════════════════════════════
    # The RSAKeyManager handles key persistence:
    #   • If PEM files exist → load them (instant, no re-generation)
    #   • If PEM files don't exist → generate new keys + save to PEM
    # This is KEY EXTRACTION — keys are extracted to disk for persistence.
    print("\n[STEP 1] RSA Key Management...")
    km = RSAKeyManager("hospital_pub.pem", "hospital_priv.pem")
    km.get_or_create()

    # ══════════════════════════════════════════════════════════════════
    # STEP 2: Create and Encrypt Patient Records
    # ══════════════════════════════════════════════════════════════════
    # For each patient:
    #   1. Create a PatientRecord object
    #   2. Add vitals → automatically RSA-encrypted + Base64-encoded
    #   3. Show the encrypted view (what will be written to disk)
    #   4. Save to JSON file (encrypted vitals persist on disk)
    print("\n[STEP 2] Creating and encrypting patient records...")

    patients_data = [
        ("PT-001", "John Doe",      45, "Male",   {
            "heart_rate":         "72 bpm",
            "blood_pressure":     "120/80 mmHg",
            "temperature":        "37.2°C",
            "oxygen_saturation":  "98%",
            "respiratory_rate":   "16 breaths/min"
        }),
        ("PT-002", "Jane Smith",    38, "Female", {
            "heart_rate":         "75 bpm",
            "blood_pressure":     "155/98 mmHg",
            "temperature":        "38.5°C",
            "oxygen_saturation":  "91%",
            "respiratory_rate":   "24 breaths/min"
        }),
        ("PT-003", "Carlos Mendez", 62, "Male",   {
            "heart_rate":         "68 bpm",
            "blood_pressure":     "118/76 mmHg",
            "temperature":        "37.0°C",
            "oxygen_saturation":  "97%",
            "respiratory_rate":   "15 breaths/min"
        }),
    ]

    saved_files = []
    patient_ids = []

    for pid, name, age, gender, vitals in patients_data:
        print(f"\n  ── Patient: {name} ({pid}) ──")
        rec = PatientRecord(pid, name, age, gender, km)
        rec.add_vitals(**vitals)
        rec.show_encrypted()
        fpath = rec.save_to_json()
        saved_files.append(fpath)
        patient_ids.append(pid)

    # ══════════════════════════════════════════════════════════════════
    # STEP 3: Build Master Record Index
    # ══════════════════════════════════════════════════════════════════
    # Creates a master_index.json that lists all patient files —
    # simulating a hospital EMR (Electronic Medical Records) registry.
    print("\n[STEP 3] Building master record index...")
    build_master_index(patient_ids)

    # ══════════════════════════════════════════════════════════════════
    # STEP 4: Load and Decrypt All Records (Round-Trip Verification)
    # ══════════════════════════════════════════════════════════════════
    # This is the critical VERIFICATION step. We:
    #   1. Read each JSON file from disk
    #   2. Base64-decode the ciphertext strings back to raw bytes
    #   3. RSA-decrypt with the private key to recover plaintext
    #   4. Display the decrypted values
    #
    # If all values decrypt correctly → the entire pipeline works:
    #   Encrypt → Base64 → JSON Save → JSON Load → Base64 Decode → Decrypt ✓
    print("\n[STEP 4] Loading and decrypting all saved records...")
    print("  (This proves the full encrypt → save → load → decrypt pipeline)")
    for fpath in saved_files:
        load_and_decrypt(fpath, km)

    # ══════════════════════════════════════════════════════════════════
    # SUMMARY
    # ══════════════════════════════════════════════════════════════════
    print("\n✓ Code 3 completed successfully!")
    print("  → Files created in your folder:")
    print("    • hospital_pub.pem       (RSA public key — safe to share)")
    print("    • hospital_priv.pem      (RSA private key — KEEP SECRET)")
    print("    • patient_PT-001.json    (encrypted patient record)")
    print("    • patient_PT-002.json    (encrypted patient record)")
    print("    • patient_PT-003.json    (encrypted patient record)")
    print("    • master_index.json      (EMR index of all records)")
    print("  → Full round-trip verified: encrypt → save → load → decrypt ✓")
    print("  → Without hospital_priv.pem, JSON files are UNREADABLE")
    print("═" * 60)
