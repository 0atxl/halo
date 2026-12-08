# Post-Quantum Cryptography (PQC) Reference Sheet (v2026-12)

Use this version-pinned reference when auditing or migrating Go, OpenSSL, TLS, and SSH systems.

## 1. Finalized NIST Standards (Aug 2024)
- **FIPS 203 — ML-KEM** (Key Encapsulation Mechanism only; formerly Kyber; cannot sign or encrypt arbitrary payloads directly; shared secret = 32B):
  - `ML-KEM-512` (Cat 1): ek 800B, dk 1632B, ct 768B
  - `ML-KEM-768` (Cat 3, general default): ek 1184B, dk 2400B, ct 1088B
  - `ML-KEM-1024` (Cat 5, CNSA 2.0): ek 1568B, dk 3168B, ct 1568B
- **FIPS 204 — ML-DSA** (Digital Signatures only; formerly Dilithium; cannot do key exchange or encryption):
  - `ML-DSA-44` (**Cat 2**): pk 1312B, sk 2560B, sig 2420B
  - `ML-DSA-65` (Cat 3, general default): pk 1952B, sk 4032B, sig 3309B
  - `ML-DSA-87` (Cat 5, CNSA 2.0): pk 2592B, sk 4896B, sig 4627B
- **FIPS 205 — SLH-DSA** (Stateless hash-based signatures; formerly SPHINCS+; 12 sets `{SHA2,SHAKE}-{128,192,256}{s,f}`):
  - `128s` (Cat 1, pk 32B, sig 7856B), `128f` (sig 17088B), `192s` (Cat 3, pk 48B, sig 16224B), `192f` (sig 35664B), `256s` (Cat 5, pk 64B, sig 29792B), `256f` (sig 49856B).

## 2. Threat Triage (Shor vs. Grover)
- **Quantum-vulnerable (Shor):** RSA (ALL sizes: 2048/3072/4096), DH/DHE/FFDHE, ECDH/ECDHE/X25519/X448, ECDSA, Ed25519/Ed448, DSA. Upgrading RSA-2048 to RSA-4096 is NOT quantum-safe.
- **Quantum-resistant symmetric/hash:** AES-256-GCM, ChaCha20-Poly1305, SHA-256/384/512, SHA-3, HMAC-SHA256/384. Do NOT flag these as Shor-vulnerable or replace symmetric encryption with ML-KEM/ML-DSA.
- **HNDL priority:** Key exchange (TLS/SSH KEX) protecting confidential traffic is highest priority; signatures/certificates are not retroactively broken by passive traffic capture (except long-lived roots/firmware).

## 3. Go Standard Library (Go 1.24+)
- **`crypto/mlkem` (Go 1.24+):** Implements ONLY **ML-KEM-768** and **ML-KEM-1024** (NO ML-KEM-512).
  - `dk, err := mlkem.GenerateKey768()` (or `GenerateKey1024()`)
  - `ek := dk.EncapsulationKey()` -> `ek.Bytes()` (1184B / 1568B); `dk.Bytes()` returns 64B seed.
  - `sharedKey, ciphertext := ek.Encapsulate()` (**sharedKey first, no error return!**)
  - `sharedKey, err := dk.Decapsulate(ciphertext)`
- **`crypto/tls` (version-gated!):**
  - **Go 1.24+:** `tls.X25519MLKEM768` is **enabled by default** in TLS 1.3 when `CurvePreferences` is empty/nil (unless `GODEBUG=tlsmlkem=0` or `MaxVersion < VersionTLS13`).
  - **Go 1.25+:** Added `tls.ConnectionState.CurveID` for in-process handshake inspection (`conn.ConnectionState().CurveID == tls.X25519MLKEM768`). In **Go 1.24**, `ConnectionState.CurveID` does **not** exist yet — verify negotiated KEX externally via `openssl s_client -brief` or packet capture.
  - **Go 1.26+:** `tls.SecP256r1MLKEM768` and `tls.SecP384r1MLKEM1024` are also included in defaults (disable with `GODEBUG=tlssecpmlkem=0`).
  - **Trap:** Explicitly setting `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}` **disables** `X25519MLKEM768`. Order in `CurvePreferences` is ignored (Go uses internal order).
  - **KEX vs. Auth:** Hybrid KEX is separate from server certificate authentication (an RSA/ECDSA cert still needs future PQC auth migration).

## 4. OpenSSL 3.5+ & OpenSSH 9.9/10.0
- **OpenSSL 3.5+:** Native `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*` in default & FIPS providers (no `oqs-provider` needed).
  - Hybrid TLS 1.3 groups: `X25519MLKEM768` (default predicted key_share in `DEFAULT`), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`.
  - Verify live handshake: `openssl s_client -connect host:443 -servername host -brief </dev/null` (inspect negotiated TLS 1.3 group) or test explicitly with `-groups X25519MLKEM768`.
  - EVP C API gotcha: `EVP_DigestSignInit_ex` with ML-DSA/SLH-DSA requires `mdname == NULL`; prefer `EVP_PKEY_sign_message_init`.
  - Legacy draft names (`X25519Kyber768Draft00`, `Kyber768`, `Dilithium3`) should be flagged when found in configs and replaced with standardized names.
- **OpenSSH:** `9.9` added `mlkem768x25519-sha256`; `10.0` made it the default KEX. Verify via `ssh -vvv` or `sshd -T | grep -i kexalgorithms`.
- **Audit discipline:** If a config omits the runtime/library version (e.g., Go version, OpenSSL version, TLS version) or effective runtime flags (`GODEBUG`, `DEFAULT` expansion), mark status as `insufficient_evidence` rather than guessing, and state the exact command/evidence needed to confirm.
