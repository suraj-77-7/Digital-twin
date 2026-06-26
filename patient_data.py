# ══════════════════════════════════════════════════════════════════════════════
# Code 1: Advanced Patient Data Storage with RSA Encryption & Key Extraction
# ══════════════════════════════════════════════════════════════════════════════
#
# PROJECT  : Patient Digital Twin — Secure Data Storage
# PURPOSE  : Store patient demographic information and vital signs using
#            RSA public-key encryption, then extract (export) the RSA keys
#            to standard PEM files on disk.
#
# WHAT IS A DIGITAL TWIN?
#   A "Digital Twin" is a virtual replica of a real-world entity — in this
#   case, a hospital patient. Instead of keeping patient charts only on
#   paper, we store a structured digital copy of the patient's identity
#   and vital signs in memory and on disk. This allows remote monitoring,
#   automated alerts, and secure data sharing between departments.
#
# WHY RSA ENCRYPTION?
#   Medical data (vital signs, diagnoses, lab results) is classified as
#   Protected Health Information (PHI) under HIPAA (Health Insurance
#   Portability and Accountability Act). Storing vitals in plaintext is
#   a compliance violation — if the database is breached, every patient's
#   private health data is exposed.
#
#   RSA (Rivest–Shamir–Adleman) is an ASYMMETRIC encryption algorithm:
#     • A PUBLIC KEY encrypts data — it can be shared with anyone.
#     • A PRIVATE KEY decrypts data — it must be kept secret.
#   This means data-entry terminals only need the public key (safe to
#   distribute), while the decryption service holds the private key
#   (locked down in a secure vault or HSM).
#
# WHAT IS KEY EXTRACTION?
#   "Key Extraction" means saving the RSA key pair to files on disk in
#   PEM (Privacy-Enhanced Mail) format. PEM is the industry-standard
#   format for storing cryptographic keys:
#     • Base64-encoded binary data
#     • Wrapped between -----BEGIN RSA PUBLIC KEY----- / -----END ... headers
#     • Human-readable (you can open .pem files in any text editor)
#   Extracting keys allows:
#     1. Persisting keys across program restarts (no re-generation needed)
#     2. Distributing the public key to other systems securely
#     3. Backing up the private key to a secure location
#
# REQUIREMENTS:
#   pip install rsa
#
# HOW TO RUN:
#   python patient_data.py
#
# ══════════════════════════════════════════════════════════════════════════════

import rsa          # Third-party RSA encryption library (pip install rsa)
import base64       # Python built-in: converts binary bytes ↔ ASCII text
from datetime import datetime  # Python built-in: timestamps for records


# ══════════════════════════════════════════════════════════════════════════════
# PATIENT CLASS — The Core Digital Twin Data Structure
# ══════════════════════════════════════════════════════════════════════════════
class Patient:
    """
    Digital Twin Patient Data Storage with RSA Encryption.

    This class represents a single patient's digital twin. It stores:
      - Demographic info (ID, name, age) in plaintext (not sensitive)
      - Vital signs as RSA-encrypted ciphertext (highly sensitive PHI)

    Each Patient instance generates its own 2048-bit RSA key pair on
    creation. This means every patient has a unique encryption key,
    providing an extra layer of isolation — compromising one patient's
    key does NOT expose other patients' data.

    Attributes:
        patient_id  (str)  : Unique hospital identifier, e.g., 'PT-001'
        name        (str)  : Patient's full name
        age         (int)  : Patient's age in years
        vitals      (dict) : Maps vital sign names → RSA-encrypted bytes
        created_at  (str)  : Timestamp when this record was created
        public_key         : RSA public key object (used to ENCRYPT)
        private_key        : RSA private key object (used to DECRYPT)
    """

    def __init__(self, patient_id: str, name: str, age: int):
        """
        Initialize a new patient record and generate an RSA key pair.

        When a Patient is created, two things happen:
          1. Demographic data is stored as plain attributes.
          2. A brand-new 2048-bit RSA key pair is generated.

        Why 2048 bits?
          The "bit length" determines the size of the prime numbers used
          in the RSA algorithm. Larger primes = harder to factor = more
          secure. 2048 bits is the NIST-recommended minimum for RSA keys
          as of 2024. It would take classical computers millions of years
          to break a 2048-bit RSA key by brute force.

        Args:
            patient_id: Unique hospital identifier (e.g., 'PT-001')
            name:       Full name of the patient
            age:        Patient age in years
        """
        # ── Store demographic data (not encrypted — not clinically sensitive)
        self.patient_id = patient_id
        self.name       = name
        self.age        = age

        # ── Initialize empty vitals dictionary
        # This will hold {vital_name: encrypted_bytes} after add_vital() calls
        self.vitals = {}

        # ── Record creation timestamp
        self.created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # ── RSA Key Generation ────────────────────────────────────────────
        # rsa.newkeys(bits) does the following internally:
        #   1. Generates two large random prime numbers (p and q)
        #   2. Computes n = p × q (the "modulus" — appears in both keys)
        #   3. Computes the public exponent e (typically 65537)
        #   4. Computes the private exponent d using the Extended Euclidean Algorithm
        #   5. Returns (PublicKey(n, e), PrivateKey(n, e, d, p, q))
        #
        # The security of RSA relies on the fact that while n = p × q is
        # easy to compute, REVERSING it (finding p and q from n) is
        # computationally infeasible for large primes. This is called the
        # "integer factorization problem."
        #
        # Note: Key generation takes 1-5 seconds because finding large
        # prime numbers requires probabilistic primality testing.
        print("  [KEY GEN] Generating 2048-bit RSA key pair...")
        (self.public_key, self.private_key) = rsa.newkeys(2048)
        print("  [KEY GEN] ✓ Key pair generated successfully!")

    # ── Vital Sign Storage ─────────────────────────────────────────────────
    def add_vital(self, vital_name: str, value: str) -> None:
        """
        Encrypt a vital sign value with RSA and store the ciphertext.

        This method takes a plaintext vital sign reading (e.g., "72 bpm")
        and transforms it into unreadable ciphertext using the patient's
        RSA public key. The original plaintext is NOT stored anywhere —
        only the encrypted version is kept in memory.

        How RSA Encryption Works (simplified):
          1. The plaintext string is converted to bytes using UTF-8 encoding
          2. PKCS#1 v1.5 padding is added (random bytes that ensure the same
             plaintext produces DIFFERENT ciphertext each time — this prevents
             attackers from detecting patterns)
          3. The padded bytes are raised to the power of the public exponent (e)
             modulo n: ciphertext = (padded_message ^ e) mod n
          4. The result is a 256-byte block of seemingly random data

        Why encrypt vitals?
          Medical data is Protected Health Information (PHI) under HIPAA.
          If an attacker breaches the database, they would only see random
          bytes like b'\\x8a\\x3f\\x7c...' instead of "Blood Pressure: 160/95".
          Without the private key, the data is useless.

        Args:
            vital_name : Label for the vital (e.g., 'Heart Rate')
            value      : Plaintext value string (e.g., '72 bpm')
        """
        # Step 1: Encode the string to bytes (RSA operates on bytes, not strings)
        # UTF-8 encoding converts characters to their byte representation
        plaintext_bytes = value.encode('utf-8')

        # Step 2: Encrypt using the public key
        # rsa.encrypt() internally:
        #   a) Adds PKCS#1 v1.5 random padding to the plaintext bytes
        #   b) Converts the padded bytes to an integer
        #   c) Computes: ciphertext_int = (padded_int ^ e) mod n
        #   d) Converts the result back to bytes (always 256 bytes for 2048-bit key)
        encrypted = rsa.encrypt(plaintext_bytes, self.public_key)

        # Step 3: Store the encrypted bytes in the vitals dictionary
        self.vitals[vital_name] = encrypted

        # Display confirmation with ciphertext size
        # A 2048-bit RSA key always produces 256-byte (2048/8) ciphertext
        print(f"  [ENCRYPT] {vital_name:25s} → encrypted ({len(encrypted)} bytes)")

    # ── Key Extraction (Export to PEM Files) ───────────────────────────────
    def extract_keys(self, pub_path="public_key.pem",
                     priv_path="private_key.pem") -> None:
        """
        Save the RSA public and private keys to PEM files on disk.

        KEY EXTRACTION is the process of serializing in-memory key objects
        to a standardized file format so they can be:
          • Persisted across program restarts
          • Shared with other systems (public key only!)
          • Backed up securely (private key)
          • Loaded by other RSA-compatible software (OpenSSL, Java, etc.)

        What is PEM Format?
          PEM (Privacy-Enhanced Mail) is the most common format for
          storing cryptographic keys and certificates. A PEM file looks like:

            -----BEGIN RSA PUBLIC KEY-----
            MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
            (Base64-encoded binary key data)
            -----END RSA PUBLIC KEY-----

          The actual key data is ASN.1 DER binary, encoded as Base64 text.
          The header/footer lines identify what type of key it is.

        What is PKCS#1?
          PKCS#1 (Public-Key Cryptography Standards #1) defines the
          mathematical format for RSA keys. save_pkcs1() serializes the
          key's components (n, e for public; n, e, d, p, q for private)
          into this standardized binary format.

        SECURITY WARNING:
          The PRIVATE KEY file must NEVER be shared, committed to Git,
          or stored in an insecure location. Anyone with the private key
          can decrypt ALL data encrypted with the corresponding public key.

        Args:
            pub_path  : File path for the public key (default: 'public_key.pem')
            priv_path : File path for the private key (default: 'private_key.pem')
        """
        # ── Save Public Key ──
        # save_pkcs1() converts the key object to PKCS#1 DER format,
        # then Base64-encodes it and wraps with PEM headers.
        # The 'wb' (write binary) mode is required because PEM data
        # is returned as bytes by the rsa library.
        with open(pub_path, 'wb') as f:
            f.write(self.public_key.save_pkcs1())

        # ── Save Private Key ──
        # The private key PEM file contains ALL key components:
        #   n (modulus), e (public exponent), d (private exponent),
        #   p (first prime), q (second prime),
        #   dp = d mod (p-1), dq = d mod (q-1), qi = q^(-1) mod p
        # These extra components enable CRT (Chinese Remainder Theorem)
        # optimization, making decryption ~4x faster.
        with open(priv_path, 'wb') as f:
            f.write(self.private_key.save_pkcs1())

        print(f"\n  [KEY EXTRACT] Public  key saved → '{pub_path}'")
        print(f"  [KEY EXTRACT] Private key saved → '{priv_path}'")
        print("  [KEY EXTRACT] ✓ Keys extracted to disk successfully!")
        print(f"  [KEY EXTRACT] ⚠ NEVER share '{priv_path}' — keep it secret!")

    # ── Patient Record Display ─────────────────────────────────────────────
    def show_info(self) -> None:
        """
        Display the complete patient record showing both encrypted ciphertext
        and decrypted plaintext side-by-side.

        This method demonstrates the full encryption-decryption cycle:
          1. For each vital sign, show a preview of the ciphertext
             (Base64-encoded for readability, since raw bytes are ugly)
          2. Decrypt using the private key to recover the original value
          3. Display both side-by-side to prove the cycle works

        How RSA Decryption Works:
          1. The ciphertext bytes are converted to an integer
          2. Computed: plaintext_int = (ciphertext_int ^ d) mod n
             where d is the private exponent (only in the private key)
          3. The PKCS#1 v1.5 padding is stripped
          4. The remaining bytes are the original plaintext
        """
        print("\n" + "═" * 60)
        print("  PATIENT DIGITAL TWIN — RECORD SUMMARY")
        print("═" * 60)
        print(f"  Patient ID  : {self.patient_id}")
        print(f"  Name        : {self.name}")
        print(f"  Age         : {self.age} years")
        print(f"  Recorded At : {self.created_at}")
        print("─" * 60)
        print("  VITAL SIGNS (Encrypted Storage + Decrypted View)")
        print("─" * 60)

        for vital_name, encrypted_bytes in self.vitals.items():
            # ── Show ciphertext preview ──
            # Base64 encoding converts binary bytes to ASCII characters,
            # making the ciphertext printable. We show only the first 32
            # characters because the full 256-byte ciphertext would be
            # ~344 Base64 characters — too long to display neatly.
            cipher_preview = base64.b64encode(encrypted_bytes).decode()[:32]

            # ── Decrypt to recover plaintext ──
            # rsa.decrypt() reverses the encryption:
            #   1. Converts ciphertext bytes to integer
            #   2. Applies modular exponentiation with private exponent d
            #   3. Strips PKCS#1 padding
            #   4. Returns the original plaintext bytes
            # We then .decode('utf-8') to convert bytes back to a string.
            decrypted = rsa.decrypt(encrypted_bytes,
                                    self.private_key).decode('utf-8')

            print(f"  {vital_name}")
            print(f"    Encrypted : {cipher_preview}...")
            print(f"    Decrypted : {decrypted}")
            print()

        print("═" * 60)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN PROGRAM — Demonstrates the complete workflow
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("\n" + "═" * 60)
    print("  PATIENT DIGITAL TWIN — DATA STORAGE SYSTEM (Code 1)")
    print("  RSA Encryption & Key Extraction Demo")
    print("═" * 60)

    # ── Step 1: Create patient and generate RSA keys ──────────────────
    # When Patient() is called, the constructor automatically generates
    # a fresh 2048-bit RSA key pair. This takes 1-5 seconds.
    print("\n[STEP 1] Creating patient and generating RSA keys...")
    patient = Patient("PT-001", "John Doe", 45)
    print("  ✓ Patient record initialized.")

    # ── Step 2: Encrypt and store vital signs ─────────────────────────
    # Each call to add_vital() encrypts the value with the public key
    # and stores only the ciphertext. The plaintext is discarded after
    # encryption — it exists only as encrypted bytes in patient.vitals.
    print("\n[STEP 2] Encrypting and storing vital signs...")
    patient.add_vital("Heart Rate",        "72 bpm")
    patient.add_vital("Blood Pressure",    "120/80 mmHg")
    patient.add_vital("Body Temperature",  "37.2°C")
    patient.add_vital("Oxygen Saturation", "98%")
    patient.add_vital("Respiratory Rate",  "16 breaths/min")

    # ── Step 3: Extract (export) RSA keys to PEM files ────────────────
    # This is the KEY EXTRACTION step. The keys are serialized from
    # in-memory objects to standardized PEM files on disk.
    # After this step, you will find two new files in your folder:
    #   • public_key.pem  — safe to share (used for encryption only)
    #   • private_key.pem — MUST keep secret (used for decryption)
    print("\n[STEP 3] Extracting RSA keys to .pem files...")
    patient.extract_keys()

    # ── Step 4: Display the encrypted patient record ──────────────────
    # This proves the encryption cycle works by showing ciphertext
    # alongside the decrypted plaintext for each vital sign.
    print("\n[STEP 4] Displaying encrypted patient record...")
    patient.show_info()

    # ── Summary ───────────────────────────────────────────────────────
    print("\n✓ Code 1 completed successfully!")
    print("  → Two PEM key files created in your folder:")
    print("    • public_key.pem  (share freely)")
    print("    • private_key.pem (KEEP SECRET)")
    print("  → All vitals encrypted with 2048-bit RSA")
    print("  → Decryption verified for all vital signs")
    print("═" * 60)
