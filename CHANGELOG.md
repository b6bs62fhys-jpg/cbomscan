# Changelog

All notable changes to `cbomscan` are documented in this file.

## [1.1.0] - 2026-12-11
### Added
- **Installable CLI package (`pyproject.toml`):** PEP 621 packaging with `setuptools` and console entry point `cbomscan = "cbomscan:main"` for `pip` / `pipx` installation.
- **CI/CD policy gate (`--fail-on`):** Optional policy enforcement (`none`, `quantum-vulnerable`, `non-hybrid`, `deprecated`) for `scan` and `scan-image`. Exits with code `2` and `POLICY FAIL:` on `stderr` *after* writing and signing all CBOM, summary, and SARIF artifacts.
- **SARIF 2.1.0 export (`--sarif`):** Standard-compliant SARIF 2.1.0 reports for GitHub Code Scanning and IDEs with rules `cbomscan/quantum-vulnerable`, `cbomscan/deprecated-crypto`, and `cbomscan/non-hybrid-pqc`, byte offsets, ELF section context, and migration guidance.
- **GitHub Actions CI:** Automated test and CLI smoke-test workflow on `ubuntu-latest` and `macos-latest` (Python 3.9 & 3.12).

## [1.0.0] - 2026-12-11
### Added
- **Hardened file & batch handling:** Safe binary validation (`read_target_file`) rejecting missing, non-regular, and empty 0-byte targets cleanly without writing partial outputs or keys; resilient `scan-image` batching that logs and skips unreadable/corrupt entries without aborting.
- **CycloneDX 1.6 compliance:** Standards-compliant `cryptoProperties` (`assetType: "certificate"` for X.509, dynamic `protocolProperties.type` mapping `tls`/`ipsec`/`ssh`/`other`, validated `algorithmProperties.primitive` fallback), deterministic sorted/deduplicated `occurrences` across all 4 evidence kinds, and hardened `_verify_occurrence` checks.
- **Post-Quantum & BSI hybrid readiness:** Detection of all 6 PQC families (`ML-KEM`, `ML-DSA`, `FN-DSA`, `SLH-DSA`, `HQC`, `Classic-McEliece`) via NIST FIPS 203/204/205 OIDs, LE/BE NTT tables, bounded ASCII strings, and `liboqs`/OpenSSL 3.5+/wolfSSL/BoringSSL symbols, plus binary-level PQC posture and BSI hybrid assessment in CBOM metadata and image summaries.
- **Cross-platform test suite:** In-memory 32/64-bit LE/BE synthetic ELF builders and comprehensive security, tamper, and PQC regression tests running natively on macOS and Linux.

## [0.7.0] - 2026-11-17
### Added
- `scan-image` batch scanning for OpenWrt/SquashFS firmware images with `summary.csv`, `summary.md`, `DT_NEEDED` origin separation (`enthält` vs. `nutzt`), kernel module (`.ko`) `.symtab` support, and `libubox`-MD5 annotation.
