# cbomscan

Finds cryptography in compiled binaries and firmware images, assesses Post-Quantum / BSI hybrid readiness, and writes **Ed25519-signed CycloneDX 1.6 CBOMs** plus optional **SARIF 2.1.0** reports for CI/CD and GitHub Code Scanning.

Every finding carries re-checkable byte-level evidence (target SHA-256 hash, byte offset, matched bytes, ELF section/segment, symbol name) that anyone can verify offline against the original binary.

---

## Installation

Requires Python 3.10+.

```bash
# Install isolated CLI via pipx
pipx install .

# Or install via pip
pip install .

# Editable development install (with pytest)
pip install -e ".[dev]"
```

Verify the installation:

```bash
cbomscan --version
```

---

## Quickstart

```bash
# Scan a single binary (writes libfoo.cbom.json + libfoo.cbom.json.sig)
cbomscan scan libfoo.so -o libfoo.cbom.json

# Scan a firmware image (SquashFS/tar) or extracted directory
cbomscan scan-image firmware.bin -o out/

# Verify signature, target SHA-256 hash, and every byte-level evidence offset
cbomscan verify libfoo.cbom.json --target libfoo.so
```

Keep `signing.pem` private; it is created on the first scan if absent and is ignored by `.gitignore`.

---

## CI/CD Policy Gate (`--fail-on`)

Both `scan` and `scan-image` support `--fail-on` to enforce cryptographic governance in CI pipelines:

| Policy value | Fails when… |
|---|---|
| `none` *(default)* | Never fails on cryptographic findings |
| `quantum-vulnerable` | Any quantum-vulnerable asymmetric algorithm (`RSA`, `ECDSA/ECDH`, `DH`, `Ed25519`, `X25519`, …) is detected |
| `non-hybrid` | Any binary using asymmetric crypto lacks a BSI-recommended `hybrid-pqc` posture (flags `quantum-vulnerable` and `pqc-only`, passes `hybrid-pqc`, `symmetric-or-hash-only`, `none`) |
| `deprecated` | Any broken/deprecated primitive (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`) is detected |

**Exit-code contract:**
- `0` — Scan succeeded and policy passed.
- `1` — Input, I/O, or verification error.
- `2` — Policy violation (`POLICY FAIL:` printed to `stderr`). **All CBOM, signature, summary, and SARIF files are still completely written and signed before exiting.**

```bash
cbomscan scan-image firmware.bin -o out/ --sarif out/cbomscan.sarif --fail-on non-hybrid
```

---

## SARIF 2.1.0 Export (`--sarif`)

Pass `--sarif <path>` to `scan` or `scan-image` to emit a standard **SARIF 2.1.0** report alongside the CycloneDX CBOM for GitHub Code Scanning or IDE viewers (e.g. VS Code SARIF Viewer):

- `cbomscan/quantum-vulnerable` — Shor-vulnerable public-key algorithms with byte offset and PQC migration advice.
- `cbomscan/deprecated-crypto` — Broken/deprecated primitives (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`).
- `cbomscan/non-hybrid-pqc` — Binaries lacking a BSI-compliant hybrid classical + PQC posture.

---

## What it detects (CycloneDX 1.6 & PQC)

- **Classical cryptography:** AES, DES, ChaCha20, Poly1305, HMAC, SHA-1/2/3, MD5, RSA, ECDSA/ECDH (P-256/P-384/P-521/secp256k1), DH, Ed25519/X25519, X.509, TLS, IPsec/IKEv2, WireGuard.
- **Post-Quantum Cryptography (PQC):**
  - **Lattice-based:** **ML-KEM** (FIPS 203 / Kyber), **ML-DSA** (FIPS 204 / Dilithium), **FN-DSA** (Falcon) — via DER OIDs, 16-byte LE/BE NTT twiddle-factor tables, bounded strings, and symbols.
  - **Conservative alternatives:** **SLH-DSA** (FIPS 205 / SPHINCS+, all 12 NIST OIDs), **HQC**, and **Classic McEliece**.
  - Covers `liboqs`, `PQClean`, OpenSSL 3.5+, wolfSSL, BoringSSL, mbedTLS, strongSwan, and Linux kernel `.ko` modules.
- **Stripped ELF support:** Reads `.dynsym` and `DT_NEEDED` directly from ELF program headers (`PT_LOAD` + `PT_DYNAMIC`), working even when section headers are removed (`sstrip`).
- **CycloneDX 1.6 compliance:** Proper `assetType` mapping (`algorithm`, `certificate`, `protocol` with `tls`/`ipsec`/`ssh`/`other`) and deterministic, byte-verified `occurrences`.
- **PQC & BSI hybrid assessment:** Classifies every binary into `hybrid-pqc`, `pqc-only` (noting lattice single-family vs. conservative diversity), `quantum-vulnerable`, `symmetric-or-hash-only`, or `none` in `metadata.properties`, `summary.csv`, and `summary.md`.

---

## Measured so far (v0.7 baseline)
- **16 OpenWrt 23.05.5 images (`scan-image`, v0.7):** 135–181 ELF files per image (8–10 quantum-vulnerable findings summed across files per image; see [results/openwrt_23.05.5_summary_en.md](results/openwrt_23.05.5_summary_en.md)).
- **Initial 5-image prototype check (v0.5):** Five OpenWrt 23.05.5 images (TP-Link WR841N v13, Archer C7 v2, Xiaomi Mi Router 4A, GL.iNet GL-B1300, x86-64), 39 ELF files (`dropbear`, `libmbed*`, `libustream-ssl`, `uhttpd`, `wpad`), all 39 `verify` OK.
- `mbedTLS` libraries: RSA, ECDSA/ECDH, DH, AES, ChaCha20, MD5, SHA-1/256/512 found with evidence. `dropbear`: SHA-256/512, ChaCha20. `wpad`: AES, ECDSA/ECDH, RSA (imported from `libmbedcrypto`, not implemented in `wpad`).

## Limits
- **Firmware unpacking:** `scan-image` unpacks SquashFS images via `unsquashfs`, tarballs, and directories. No unpacking of FIT, UBI, or proprietary firmware containers.
- **Case-insensitive filesystems:** On macOS APFS/HFS+, colliding paths inside SquashFS images are skipped with a warning.
- **Detection scope:** Constant-, OID-, string-, symbol-, and `DT_NEEDED`-based (no disassembly). Hand-written assembler immediates or fully inlined crypto without tables/symbols may be missed.
- **Dependencies vs. own code:** `nutzt` indicates a `DT_NEEDED` library link only; `enthält` indicates constants, strings, or symbols directly inside the binary.
- **Signature semantics:** The Ed25519 signature proves integrity and issuer of the CBOM, not completeness of detection.

---

## Testing & License

```bash
pytest -v
```

Cross-platform synthetic 32/64-bit LE/BE ELF, policy-gate, SARIF, tamper, and PQC tests run on both macOS and Linux (only the optional real-compiler `gcc` test requires Linux + `gcc`).

See [CHANGELOG.md](CHANGELOG.md) for release history and [LICENSE](LICENSE) (MIT).

## Beispiel & Auswertung
- Signiertes Beispiel-CBOM aus OpenWrt 23.05.5 (TP-Link Archer C7 v2, `libmbedcrypto.so.2.28.9`) inkl. Verifikationsanleitung: [examples/openwrt_beispiel.md](examples/openwrt_beispiel.md).
- Batch-Auswertung von 16 OpenWrt-23.05.5-Images: [results/openwrt_23.05.5_summary_en.md](results/openwrt_23.05.5_summary_en.md) (Deutsch: [results/openwrt_23.05.5_auswertung.md](results/openwrt_23.05.5_auswertung.md)).
