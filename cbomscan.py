#!/usr/bin/env python3
"""cbomscan: find cryptography in binaries/firmware, emit a signed CycloneDX 1.6 CBOM
whose every finding carries re-checkable evidence (file hash, byte offset, pattern bytes).

  cbomscan.py scan       <file> -o out.cbom.json [--key key.pem]
  cbomscan.py scan-image <fw_or_dir> -o outdir/ [--key key.pem]
  cbomscan.py verify     out.cbom.json --target <file>
"""
import argparse, base64, csv, hashlib, json, os, re, shutil, subprocess, sys, tarfile, tempfile, uuid
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

VERSION = "1.1.0"
H = bytes.fromhex
# (name, family, primitive, qvuln, pattern bytes, note)
SIGS = [
    ("AES", "AES", "block-cipher", False, H("637c777bf26b6fc53001672bfed7ab76"), "forward S-box"),
    ("AES", "AES", "block-cipher", False, H("52096ad53036a538bf40a39e81f3d7fb"), "inverse S-box"),
    ("SHA-256", "SHA-2", "hash", False, H("98 2f 8a 42 91 44 37 71".replace(" ", "")), "round constants K[0..1] LE"),
    ("SHA-256", "SHA-2", "hash", False, H("428a2f9871374491"), "round constants K[0..1] BE"),
    ("SHA-512", "SHA-2", "hash", False, H("428a2f98d728ae22"), "round constants K[0] BE"),
    ("SHA-512", "SHA-2", "hash", False, H("22ae28d7982f8a42"), "round constants K[0] LE"),
    ("SHA-1", "SHA-1", "hash", False, H("0123456789abcdeffedcba9876543210f0e1d2c3"), "init (BE)"),
    ("MD5", "MD5", "hash", False, H("78a46ad756b7c7e8"), "round constants LE"),
    ("SHA-3", "SHA-3", "hash", False, H("0100000000000000" "8280000000000000" "8a80000000000080"), "Keccak round constants LE"),
    ("ChaCha20", "ChaCha", "stream-cipher", False, b"expand 32-byte k", "sigma constant"),
    ("secp256r1", "ECDSA/ECDH", "pke", True, H("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"), "P-256 prime"),
    ("secp256r1", "ECDSA/ECDH", "pke", True, H("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"), "P-256 order"),
    ("secp256k1", "ECDSA/ECDH", "pke", True, H("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"), "secp256k1 prime"),
    ("secp384r1", "ECDSA/ECDH", "pke", True, H("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"), "P-384 prime"),
    ("Curve25519", "EdDSA/X25519", "pke", True, H("ed" + "ff" * 30 + "7f"), "2^255-19 LE"),
    # DER-encoded OIDs (tag 06 + len + value)
    ("RSA", "RSA", "pke", True, H("06092a864886f70d010101"), "OID rsaEncryption"),
    ("ECDSA/ECDH", "EC", "pke", True, H("06072a8648ce3d0201"), "OID id-ecPublicKey"),
    ("secp256r1", "ECDSA/ECDH", "pke", True, H("06082a8648ce3d030107"), "OID prime256v1"),
    ("secp384r1", "ECDSA/ECDH", "pke", True, H("06052b81040022"), "OID secp384r1"),
    ("secp521r1", "ECDSA/ECDH", "pke", True, H("06052b81040023"), "OID secp521r1"),
    ("Ed25519", "EdDSA", "signature", True, H("06032b6570"), "OID Ed25519"),
    ("X25519", "ECDH", "key-agree", True, H("06032b656e"), "OID X25519"),
    ("ML-KEM-512", "ML-KEM", "kem", False, H("0609608648016503040401"), "OID ML-KEM-512"),
    ("ML-KEM-768", "ML-KEM", "kem", False, H("0609608648016503040402"), "OID ML-KEM-768"),
    ("ML-KEM-1024", "ML-KEM", "kem", False, H("0609608648016503040403"), "OID ML-KEM-1024"),
    ("ML-DSA-44", "ML-DSA", "signature", False, H("0609608648016503040311"), "OID ML-DSA-44"),
    ("ML-DSA-65", "ML-DSA", "signature", False, H("0609608648016503040312"), "OID ML-DSA-65"),
    ("ML-DSA-87", "ML-DSA", "signature", False, H("0609608648016503040313"), "OID ML-DSA-87"),
    # NIST FIPS 205 SLH-DSA DER OIDs (2.16.840.1.101.3.4.3.20..31)
    ("SLH-DSA-SHA2-128s", "SLH-DSA", "signature", False, H("0609608648016503040314"), "OID SLH-DSA-SHA2-128s"),
    ("SLH-DSA-SHA2-128f", "SLH-DSA", "signature", False, H("0609608648016503040315"), "OID SLH-DSA-SHA2-128f"),
    ("SLH-DSA-SHA2-192s", "SLH-DSA", "signature", False, H("0609608648016503040316"), "OID SLH-DSA-SHA2-192s"),
    ("SLH-DSA-SHA2-192f", "SLH-DSA", "signature", False, H("0609608648016503040317"), "OID SLH-DSA-SHA2-192f"),
    ("SLH-DSA-SHA2-256s", "SLH-DSA", "signature", False, H("0609608648016503040318"), "OID SLH-DSA-SHA2-256s"),
    ("SLH-DSA-SHA2-256f", "SLH-DSA", "signature", False, H("0609608648016503040319"), "OID SLH-DSA-SHA2-256f"),
    ("SLH-DSA-SHAKE-128s", "SLH-DSA", "signature", False, H("060960864801650304031a"), "OID SLH-DSA-SHAKE-128s"),
    ("SLH-DSA-SHAKE-128f", "SLH-DSA", "signature", False, H("060960864801650304031b"), "OID SLH-DSA-SHAKE-128f"),
    ("SLH-DSA-SHAKE-192s", "SLH-DSA", "signature", False, H("060960864801650304031c"), "OID SLH-DSA-SHAKE-192s"),
    ("SLH-DSA-SHAKE-192f", "SLH-DSA", "signature", False, H("060960864801650304031d"), "OID SLH-DSA-SHAKE-192f"),
    ("SLH-DSA-SHAKE-256s", "SLH-DSA", "signature", False, H("060960864801650304031e"), "OID SLH-DSA-SHAKE-256s"),
    ("SLH-DSA-SHAKE-256f", "SLH-DSA", "signature", False, H("060960864801650304031f"), "OID SLH-DSA-SHAKE-256f"),
    # PQC NTT twiddle-factor tables (16-byte prefixes, LE & BE)
    ("ML-KEM", "ML-KEM", "kem", False, H("ecfb0afd99fe13fad5058e051f01ca00"), "NTT zetas[0..7] LE (q=3329)"),
    ("ML-KEM", "ML-KEM", "kem", False, H("fbecfd0afe99fa1305d5058e011f00ca"), "NTT zetas[0..7] BE (q=3329)"),
    ("ML-DSA", "ML-DSA", "signature", False, H("f76400000231d8ff0315f8ff449e0300"), "NTT zetas[1..4] LE (q=8380417)"),
    ("ML-DSA", "ML-DSA", "signature", False, H("000064f7ffd83102fff8150300039e44"), "NTT zetas[1..4] BE (q=8380417)"),
    ("FN-DSA", "FN-DSA", "signature", False, H("fb0fd01e342bc82b301bf61083181f26"), "Falcon GMb[0..7] LE (q=12289)"),
    ("FN-DSA", "FN-DSA", "signature", False, H("0ffb1ed02b342bc81b3010f61883261f"), "Falcon GMb[0..7] BE (q=12289)"),
]
# printable-string evidence
STRS = [
    ("RSA", "RSA", "pke", True, rb"TLS_RSA_WITH_[A-Z0-9_]+|rsa_pkcs1_[a-z0-9]+|RSA_PKCS1_[A-Z0-9_]+"),
    ("ECDSA/ECDH", "EC", "pke", True, rb"TLS_ECDHE_[A-Z0-9_]+|ecdsa_secp[0-9a-z]+|ECDSA"),
    ("ML-KEM", "ML-KEM", "kem", False, rb"(?i)\b(?:(?:x25519|secp256r1|secp384r1)?ml-?kem(?:-(?:512|768|1024)|[0-9]*)?|(?:x25519)?kyber[-_]?(?:512|768|1024))\b"),
    ("ML-DSA", "ML-DSA", "signature", False, rb"(?i)\b(?:ml-?dsa(?:-(?:44|65|87)|[0-9]*)?|dilithium[-_]?[235])\b"),
    ("FN-DSA", "FN-DSA", "signature", False, rb"(?i)\b(?:fn-?dsa(?:-(?:512|1024))?|falcon-(?:padded-)?(?:512|1024))\b"),
    ("SLH-DSA", "SLH-DSA", "signature", False, rb"(?i)\b(?:slh-?dsa(?:-(?:sha2|shake)-(?:128|192|256)[sf])?|sphincs\+?-(?:sha2|shake|haraka)-(?:128|192|256)[sf](?:-(?:simple|robust))?)\b"),
    ("HQC", "HQC", "kem", False, rb"(?i)\bhqc-(?:128|192|256|1|3|5)\b"),
    ("Classic-McEliece", "Classic-McEliece", "kem", False, rb"(?i)\b(?:classic[-_ ]?mceliece(?:-[0-9]+f?)?|mceliece(?:348864|460896|6688128|6960119|8192128)f?)\b"),
]
LIBS = re.compile(rb"(OpenSSL [0-9]\.[0-9.]+[a-z]?|libgcrypt [0-9.]+|Libgcrypt version [0-9.]+|mbed TLS [0-9.]+|wolfSSL [0-9.]+|GnuTLS [0-9.]+|libsodium [0-9.]+|BoringSSL|LibreSSL [0-9.]+)", re.I)


def find_all(data, pat, limit=50):
    out, i = [], 0
    while len(out) < limit:
        i = data.find(pat, i)
        if i < 0:
            break
        out.append(i)
        i += 1
    return out


# symbol name -> (asset, family, primitive, quantum-vulnerable)
SYMRULES = [
    (re.compile(r"^(mbedtls_aes_|AES_(set|encrypt|decrypt|cbc)|EVP_aes|wc_Aes|gcry_cipher_|aes_(crypter|plugin)_create)"), "AES", "AES", "block-cipher", False),
    (re.compile(r"^(des_(crypter|plugin)_create|des_SPtrans)"), "DES", "DES", "block-cipher", False),
    (re.compile(r"^(hmac_(plugin|prf|signer)_create)"), "HMAC", "HMAC", "mac", False),
    (re.compile(r"^x509_(cert|crl|ac|ocsp)_"), "X.509", "X.509", "certificate", None),
    (re.compile(r"^(libcharon_(init|deinit)|vici_(connect|init|deinit)|charon$)"), "IPsec/IKEv2", "IPsec", "protocol", None),
    (re.compile(r"^(mbedtls_rsa_|RSA_(new|generate|public|private|sign|verify)|wc_Rsa|EVP_PKEY_RSA)"), "RSA", "RSA", "pke", True),
    (re.compile(r"^(mbedtls_ecdsa_|mbedtls_ecdh_|ECDSA_|ECDH_|EC_KEY_|wc_ecc_)"), "ECDSA/ECDH", "EC", "pke", True),
    (re.compile(r"^(mbedtls_dhm_|DH_(new|generate|compute)|wc_Dh)"), "DH", "DH", "key-agree", True),
    (re.compile(r"(?i)(ed25519|curve25519|x25519)"), "Curve25519", "EdDSA/X25519", "pke", True),
    (re.compile(r"^(mbedtls_chacha20|chacha20_|wc_Chacha|chacha_(init|crypt)_arch|hchacha_block_arch|x?chacha20poly1305_)"), "ChaCha20", "ChaCha", "stream-cipher", False),
    (re.compile(r"^(poly1305_(init|update|final)_arch|x?chacha20poly1305_)"), "Poly1305", "Poly1305", "mac", False),
    (re.compile(r"^(crypto_(un)?register_(skciphers|shash|ahash|aead|cipher|rng|akcipher|kpp)|crypto_has_(alg|ahash))"), "Linux-Kernel-Crypto-API", "Kernel-Crypto", "other", None),
    (re.compile(r"^wg_"), "WireGuard", "WireGuard", "protocol", None),
    (re.compile(r"^(mbedtls_sha256|SHA256_|wc_Sha256|sha256_)"), "SHA-256", "SHA-2", "hash", False),
    (re.compile(r"^(mbedtls_sha512|SHA512_|wc_Sha512|sha512_)"), "SHA-512", "SHA-2", "hash", False),
    (re.compile(r"^(mbedtls_sha1|SHA1_|wc_Sha_|sha1_)"), "SHA-1", "SHA-1", "hash", False),
    (re.compile(r"^(mbedtls_md5|MD5_|md5_)"), "MD5", "MD5", "hash", False),
    (re.compile(r"^(mbedtls_ssl_|SSL_(new|connect|accept|CTX_new|read|write)|wolfSSL_(connect|accept)|gnutls_(handshake|init)|tls_|uclient_http_set_ssl_ctx)"), "TLS", "TLS", "protocol", None),
    (re.compile(r"(?i)(OQS_KEM_classic_mceliece|PQCLEAN_MCELIECE|classic_?mceliece|mceliece(348864|460896|6688128|6960119|8192128))"), "Classic-McEliece", "Classic-McEliece", "kem", False),
    (re.compile(r"(?i)(OQS_KEM_hqc|PQCLEAN_HQC|^(wc_Hqc|ossl_hqc_|hqc_(128|192|256|1|3|5|kem|pke|rmrs)_))"), "HQC", "HQC", "kem", False),
    (re.compile(r"(?i)(OQS_SIG_falcon|PQCLEAN_FALCON|fn_?dsa|^(wc_Falcon|ossl_fn_dsa_|falcon_(512|1024|sign|vrfy|verify|keygen|inner)_))"), "FN-DSA", "FN-DSA", "signature", False),
    (re.compile(r"(?i)(OQS_SIG_(sphincs|slh_?dsa)|PQCLEAN_SPHINCS|ossl_slh_dsa_|wc_(Sphincs|SlhDsa)|slh_?dsa|sphincs)"), "SLH-DSA", "SLH-DSA", "signature", False),
    (re.compile(r"(?i)(ml_?kem|kyber)"), "ML-KEM", "ML-KEM", "kem", False),
    (re.compile(r"(?i)(ml_?dsa|dilithium)"), "ML-DSA", "ML-DSA", "signature", False),
]

NEEDED_RULES = [
    (re.compile(r"^(libssl|libmbedtls|libwolfssl|libgnutls|libustream-ssl)"), "TLS", "TLS", "protocol", None),
    (re.compile(r"^(libstrongswan|libcharon)"), "IPsec/IKEv2", "IPsec", "protocol", None),
    (re.compile(r"^(libcrypto|libmbedcrypto|libmbedx509|libsodium|libgcrypt|libnettle|libssh|liboqs)"), "Crypto-Library", "Library", "other", None),
]


def _u(data, off, n, le):
    return int.from_bytes(data[off:off + n], "little" if le else "big")


def elf_dynamic(path):
    """Read the dynamic section through the PROGRAM headers, so it also works on binaries whose
    section headers were removed (sstrip, as in OpenWrt). Returns dict or None."""
    try:
        from elftools.elf.elffile import ELFFile
        data = open(path, "rb").read()
        e = ELFFile(open(path, "rb"))
        le, is64 = e.little_endian, e.elfclass == 64
        loads = [(g["p_vaddr"], g["p_offset"], g["p_filesz"]) for g in e.iter_segments() if g["p_type"] == "PT_LOAD"]
        dyn = next((g for g in e.iter_segments() if g["p_type"] == "PT_DYNAMIC"), None)
        if dyn is None:
            return None
        def off(v):
            for va, fo, sz in loads:
                if va <= v < va + sz:
                    return fo + (v - va)
            return None
        w = 8 if is64 else 4
        tags, needed, o = {}, [], dyn["p_offset"]
        while o + 2 * w <= len(data) and o < dyn["p_offset"] + dyn["p_filesz"]:
            tag, val = _u(data, o, w, le), _u(data, o + w, w, le)
            o += 2 * w
            if tag == 0:
                break
            if tag == 1:
                needed.append(val)
            else:
                tags.setdefault(tag, val)
        return dict(data=data, le=le, is64=is64, tags=tags, needed=needed, off=off, w=w)
    except Exception:
        return None


def _cstr(data, o):
    end = data.find(b"\0", o)
    return data[o:end].decode("ascii", "replace") if end > o else ""


def _symcount(d):
    data, le, off, t = d["data"], d["le"], d["off"], d["tags"]
    if 4 in t and off(t[4]) is not None:  # DT_HASH: nchain == number of symbols
        return _u(data, off(t[4]) + 4, 4, le)
    if 0x6ffffef5 in t and off(t[0x6ffffef5]) is not None:  # DT_GNU_HASH
        g = off(t[0x6ffffef5])
        nb, symoff, bloom = _u(data, g, 4, le), _u(data, g + 4, 4, le), _u(data, g + 8, 4, le)
        bk = g + 16 + bloom * d["w"]
        hi = max((_u(data, bk + 4 * i, 4, le) for i in range(nb)), default=0)
        if hi < symoff:
            return symoff
        ch = bk + 4 * nb
        while _u(data, ch + 4 * (hi - symoff), 4, le) & 1 == 0 and hi < symoff + 100000:
            hi += 1
        return hi + 1
    if 5 in t and 6 in t and off(t[5]) and off(t[6]) and off(t[5]) > off(t[6]):  # strtab after symtab
        return (off(t[5]) - off(t[6])) // (24 if d["is64"] else 16)
    return 0


def _match_sym(name, off_val, how, seen, out):
    if not name or name in seen:
        return
    for rx, asset, fam, prim, qv in SYMRULES:
        if rx.search(name):
            seen.add(name)
            out.append((asset, fam, prim, qv, off_val, name, how))
            break


def elf_symbols(path):
    """Crypto function names in .dynsym (via PT_DYNAMIC) or .symtab (e.g. kernel .ko modules)."""
    out, seen, d = [], set(), elf_dynamic(path)
    if d and 5 in d["tags"] and 6 in d["tags"]:
        data, le, off, t = d["data"], d["le"], d["off"], d["tags"]
        st, sy = off(t[5]), off(t[6])
        if st is not None and sy is not None:
            ent = 24 if d["is64"] else 16
            for i in range(min(_symcount(d), 20000)):
                o = sy + i * ent
                if o + ent > len(data):
                    break
                nm = _u(data, o, 4, le)
                shndx = _u(data, o + (6 if d["is64"] else 14), 2, le)
                name = _cstr(data, st + nm) if nm else ""
                _match_sym(name, st + nm, "imported" if shndx == 0 else "defined", seen, out)
            return out
    try:
        from elftools.elf.elffile import ELFFile
        with open(path, "rb") as fh:
            e = ELFFile(fh)
            st = e.get_section_by_name(".symtab")
            if st is None:
                return out
            strsec = e.get_section(st["sh_link"])
            str_off = strsec["sh_offset"]
            for sym in st.iter_symbols():
                if not sym.name:
                    continue
                how = "imported" if sym["st_shndx"] == "SHN_UNDEF" else "defined"
                _match_sym(sym.name, str_off + sym["st_name"], how, seen, out)
    except Exception:
        pass
    return out


def elf_needed(path):
    """DT_NEEDED entries with the file offset of each name; works without section headers."""
    d = elf_dynamic(path)
    if not d or 5 not in d["tags"]:
        return []
    st = d["off"](d["tags"][5])
    return [(_cstr(d["data"], st + v), st + v) for v in d["needed"]] if st is not None else []


def elf_info(path):
    """(sections-or-segments, stripped). Falls back to program segments when section headers are gone."""
    try:
        from elftools.elf.elffile import ELFFile
        with open(path, "rb") as fh:
            e = ELFFile(fh)
            secs = [(x["sh_offset"], x["sh_offset"] + x["sh_size"], x.name) for x in e.iter_sections()
                    if x["sh_size"] and x["sh_type"] != "SHT_NOBITS"]
            if not secs:
                segs = []
                for g in e.iter_segments():
                    if g["p_type"] in ("PT_LOAD", "PT_DYNAMIC") and g["p_filesz"]:
                        f = g["p_flags"]
                        segs.append((g["p_offset"], g["p_offset"] + g["p_filesz"],
                                     "segment:%s:%s%s%s" % (g["p_type"][3:], "R" if f & 4 else "-", "W" if f & 2 else "-", "X" if f & 1 else "-")))
                return segs, True
            return secs, e.get_section_by_name(".symtab") is None
    except Exception:
        return [], None


def section_of(secs, off):
    for a, b, n in secs:
        if a <= off < b:
            return n
    return None


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


NON_CRYPTO_KMODS = {"crc32c_generic.ko", "crypto_null.ko"}

CDX16_PRIMITIVES = {
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
    "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
}
PROTOCOL_TYPE_MAP = {
    "tls": "tls",
    "ipsec": "ipsec",
    "ipsec/ikev2": "ipsec",
    "ssh": "ssh",
    "wireguard": "other",
}
PQC_LATTICE_FAMILIES = {"ML-KEM", "ML-DSA", "FN-DSA"}
PQC_CONSERVATIVE_FAMILIES = {"SLH-DSA", "HQC", "Classic-McEliece"}
PQC_FAMILIES = PQC_LATTICE_FAMILIES | PQC_CONSERVATIVE_FAMILIES
CLASSICAL_ASYM_FAMILIES = {"RSA", "EC", "ECDSA/ECDH", "ECDH", "EdDSA", "EdDSA/X25519", "DH", "DSA"}
_HYBRID_MARKER = re.compile(r"(?i)\b(x25519|secp256r1|secp384r1|ed25519|ecdsa|rsa)[-_+]?(?:ml[-_]?kem|kyber|ml[-_]?dsa|dilithium|slh[-_]?dsa|hqc|mceliece)")
_HYBRID_CLASSICAL_MAP = {"x25519": "ECDH", "secp256r1": "ECDSA/ECDH", "secp384r1": "ECDSA/ECDH", "ed25519": "EdDSA", "ecdsa": "EC", "rsa": "RSA"}


def _assess_pqc_readiness(findings):
    """Classify binary PQC posture, hybrid readiness (BSI), and family diversity."""
    if not findings:
        return dict(posture="none", hybrid_ready=False, pqc_families=[], classical_asymmetric_families=[], pqc_diversity="none", note="")
    pqc_set = {f["family"] for f in findings.values() if f["family"] in PQC_FAMILIES}
    cls_set = {f["family"] for f in findings.values() if f["qvuln"] is True or f["family"] in CLASSICAL_ASYM_FAMILIES}
    explicit_hybrid = False
    for f in findings.values():
        for e in f.get("ev", []):
            m = _HYBRID_MARKER.search(e.get("note", ""))
            if m:
                explicit_hybrid = True
                cls_set.add(_HYBRID_CLASSICAL_MAP[m.group(1).lower()])
    pqc_fams, cls_fams = sorted(pqc_set), sorted(cls_set)
    has_lat = bool(pqc_set & PQC_LATTICE_FAMILIES)
    has_cons = bool(pqc_set & PQC_CONSERVATIVE_FAMILIES)
    diversity = "multi-family" if (has_lat and has_cons) else ("conservative-only" if has_cons else ("lattice-only" if has_lat else "none"))
    if pqc_fams and (cls_fams or explicit_hybrid):
        div_label = {"multi-family": "Gitter- & konservative PQC", "conservative-only": "konservative PQC", "lattice-only": "Gitter-PQC"}[diversity]
        return dict(posture="hybrid-pqc", hybrid_ready=True, pqc_families=pqc_fams, classical_asymmetric_families=cls_fams, pqc_diversity=diversity, note=f"BSI-Hybrid (klassisch + {div_label})")
    if pqc_fams:
        note_map = {
            "lattice-only": "Single-Family-Risiko: nur Gitter-PQC ohne klassisches Backup",
            "conservative-only": "Nur konservative PQC ohne klassisches Backup",
            "multi-family": "Multi-Family-PQC (Gitter + konservativ) ohne klassisches Backup",
        }
        return dict(posture="pqc-only", hybrid_ready=False, pqc_families=pqc_fams, classical_asymmetric_families=cls_fams, pqc_diversity=diversity, note=note_map[diversity])
    if cls_fams:
        return dict(posture="quantum-vulnerable", hybrid_ready=False, pqc_families=[], classical_asymmetric_families=cls_fams, pqc_diversity="none", note="")
    return dict(posture="symmetric-or-hash-only", hybrid_ready=False, pqc_families=[], classical_asymmetric_families=[], pqc_diversity="none", note="")


def _build_crypto_properties(name, family, primitive):
    """Build a CycloneDX 1.6 compliant cryptoProperties object for a finding."""
    if primitive == "certificate":
        props = {"assetType": "certificate"}
        if "x.509" in (name.lower(), family.lower()):
            props["certificateProperties"] = {"certificateFormat": "X.509"}
        return props
    if primitive == "related-crypto-material":
        return {"assetType": "related-crypto-material"}
    if primitive == "protocol":
        proto_type = PROTOCOL_TYPE_MAP.get(name.lower()) or PROTOCOL_TYPE_MAP.get(family.lower(), "other")
        return {"assetType": "protocol", "protocolProperties": {"type": proto_type}}
    alg_prim = primitive if primitive in CDX16_PRIMITIVES else "other"
    return {"assetType": "algorithm", "algorithmProperties": {"primitive": alg_prim}}


def read_target_file(path):
    """Validate and read a non-empty regular target file as bytes."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"target file not found: {path}")
    if not os.path.isfile(path):
        raise ValueError(f"target path is not a regular file: {path}")
    with open(path, "rb") as fh:
        data = fh.read()
    if not data:
        raise ValueError(f"target file is empty (0 bytes): {path}")
    return data


_EV_KIND_ORDER = {"bytes": 0, "ascii": 1, "symbol": 2, "dt_needed": 3}


def _make_occurrence(location, offset, kind, pat_hex, note, section, symbol=None):
    """Build a deterministic CycloneDX 1.6 occurrence with re-checkable context."""
    occ = {
        "location": location,
        "offset": offset,
        "additionalContext": json.dumps(
            {"elf_section": section, "kind": kind, "note": note, "pattern_hex": pat_hex},
            sort_keys=True,
        ),
    }
    if symbol:
        occ["symbol"] = symbol
    return occ


def scan(path):
    data = read_target_file(path)
    fhash = hashlib.sha256(data).hexdigest()
    base = os.path.basename(path)
    findings = {}  # name -> dict
    def add(name, fam, prim, qv, off, kind, pat_hex, note, sym=None):
        f = findings.setdefault(name, dict(family=fam, primitive=prim, qvuln=qv, ev=[], ev_seen=set(), kinds=set(), syms=set()))
        f["n"] = f.get("n", 0) + 1
        f["kinds"].add(kind)
        if kind == "symbol":
            f["imp" if " imported " in note else "def"] = f.get("imp" if " imported " in note else "def", 0) + 1
            f["syms"].add(sym or note.split()[-1])
        ev_key = (off, kind, pat_hex, note)
        if ev_key not in f["ev_seen"]:
            f["ev_seen"].add(ev_key)
            f["ev"].append(dict(offset=off, kind=kind, pattern=pat_hex, note=note, symbol=sym))
    if base not in NON_CRYPTO_KMODS:
        for name, fam, prim, qv, pat, note in SIGS:
            for off in find_all(data, pat, 3):
                add(name, fam, prim, qv, off, "bytes", pat.hex(), note)
        for name, fam, prim, qv, rx in STRS:
            n = 0
            for m in re.finditer(rx, data):
                add(name, fam, prim, qv, m.start(), "ascii", m.group(0).hex(), "string " + m.group(0).decode("ascii", "replace")[:40])
                n += 1
                if n >= 3:
                    break
        for name, fam, prim, qv, off, sym, how in elf_symbols(path):
            add(name, fam, prim, qv, off, "symbol", sym.encode().hex(), "dynsym " + how + " " + sym, sym=sym)
    libs = {}
    for m in LIBS.finditer(data):
        libs.setdefault(m.group(0).decode(), (m.start(), m.group(0), "ascii", "library string"))
    for need, off in elf_needed(path):
        libs.setdefault("needs " + need, (off, need.encode(), "dt_needed", "DT_NEEDED " + need))
        if base not in NON_CRYPTO_KMODS:
            for rx, asset, fam, prim, qv in NEEDED_RULES:
                if rx.search(need):
                    add(asset, fam, prim, qv, off, "dt_needed", need.encode().hex(), "DT_NEEDED " + need)
                    break
    secs, stripped = elf_info(path)
    for f in findings.values():
        f["ev"].sort(key=lambda e: (_EV_KIND_ORDER.get(e["kind"], 9), e["offset"], e["pattern"], e["note"]))
        f["ev"] = f["ev"][:8]
        for e in f["ev"]:
            e["section"] = section_of(secs, e["offset"])
    comps = []
    for name, f in sorted(findings.items()):
        origin = "enthält" if any(k != "dt_needed" for k in f["kinds"]) else "nutzt"
        props = [
            {"name": "cbomscan:quantum-vulnerable", "value": "unknown" if f["qvuln"] is None else str(f["qvuln"]).lower()},
            {"name": "cbomscan:family", "value": f["family"]},
            {"name": "cbomscan:origin", "value": origin},
            {"name": "cbomscan:matches-total", "value": str(f.get("n", 0))},
            {"name": "cbomscan:evidence-listed", "value": str(len(f["ev"]))},
            {"name": "cbomscan:symbols-imported", "value": str(f.get("imp", 0))},
            {"name": "cbomscan:symbols-defined", "value": str(f.get("def", 0))},
        ]
        if name == "MD5" and f["syms"] and f["syms"] <= {"md5_begin", "md5_hash", "md5_end"} and f["kinds"] == {"symbol"}:
            props.append({"name": "cbomscan:note", "value": "Prüfsumme, nicht sicherheitsrelevant genutzt"})
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/" + name.replace("/", "-"),
            "name": name,
            "cryptoProperties": _build_crypto_properties(name, f["family"], f["primitive"]),
            "properties": props,
            "evidence": {"occurrences": [
                _make_occurrence(base, e["offset"], e["kind"], e["pattern"], e["note"], e["section"], e.get("symbol"))
                for e in f["ev"]]},
        })
    for lib, (off, raw, kind, note) in sorted(libs.items()):
        comps.append({"type": "library", "name": lib, "bom-ref": "lib/" + lib.replace(" ", "-"),
                      "evidence": {"occurrences": [
                          _make_occurrence(base, off, kind, raw.hex(), note, section_of(secs, off))]}})
    readiness = _assess_pqc_readiness(findings)
    meta_props = [
        {"name": "cbomscan:elf-stripped", "value": str(stripped).lower()},
        {"name": "cbomscan:pqc-posture", "value": readiness["posture"]},
        {"name": "cbomscan:hybrid-ready", "value": str(readiness["hybrid_ready"]).lower()},
        {"name": "cbomscan:pqc-diversity", "value": readiness["pqc_diversity"]},
        {"name": "cbomscan:pqc-families", "value": ", ".join(readiness["pqc_families"]) or "none"},
        {"name": "cbomscan:classical-asymmetric-families", "value": ", ".join(readiness["classical_asymmetric_families"]) or "none"},
    ]
    if readiness["note"]:
        meta_props.append({"name": "cbomscan:pqc-note", "value": readiness["note"]})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "cbomscan", "version": VERSION}]},
                     "properties": meta_props,
                     "component": {"type": "file", "name": base, "bom-ref": "target",
                                   "hashes": [{"alg": "SHA-256", "content": fhash}]}},
        "components": comps,
    }
    return bom


def load_key(p):
    if os.path.exists(p):
        return serialization.load_pem_private_key(open(p, "rb").read(), None)
    k = Ed25519PrivateKey.generate()
    open(p, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return k


def write_signed_cbom(bom, out_path, key_path):
    """Write a CycloneDX CBOM and its detached Ed25519 signature."""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as fh:
        json.dump(bom, fh, indent=1)
    k = load_key(key_path)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sig = k.sign(canon(bom))
    with open(out_path + ".sig", "w") as fh:
        json.dump({"alg": "Ed25519", "publicKey": base64.b64encode(pub).decode(),
                   "signature": base64.b64encode(sig).decode(), "signs": "canonical JSON of the CBOM"},
                  fh, indent=1)


def _prop(c, key, default=""):
    return next((p["value"] for p in c.get("properties", []) if p["name"] == key), default)


def _cbom_summary(bom):
    assets = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    vuln = [c["name"] for c in assets if _prop(c, "cbomscan:quantum-vulnerable") == "true"]
    needs = [c["name"][6:] for c in bom["components"] if c["type"] == "library" and c["name"].startswith("needs ")]
    meta = bom.get("metadata", {})
    pqc = {
        "posture": _prop(meta, "cbomscan:pqc-posture", "none"),
        "hybrid_ready": _prop(meta, "cbomscan:hybrid-ready", "false"),
        "pqc_families": _prop(meta, "cbomscan:pqc-families", "none"),
        "pqc_diversity": _prop(meta, "cbomscan:pqc-diversity", "none"),
        "pqc_note": _prop(meta, "cbomscan:pqc-note", ""),
    }
    return assets, vuln, needs, pqc


POLICY_CHOICES = ("none", "quantum-vulnerable", "non-hybrid", "deprecated")
DEPRECATED_ALGS = {"MD5", "SHA-1", "DES", "3DES", "RC4"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_RULES = [
    {
        "id": "cbomscan/quantum-vulnerable",
        "name": "QuantumVulnerableCrypto",
        "shortDescription": {"text": "Quantum-vulnerable public-key cryptography detected"},
        "fullDescription": {"text": "Asymmetric algorithms (RSA, ECDSA/ECDH, DH, Ed25519/X25519) are vulnerable to Shor's algorithm on cryptographically relevant quantum computers."},
        "help": {"text": "Plan migration to NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA), BSI-recommended hybrid schemes (e.g. X25519MLKEM768), or conservative alternatives (HQC, Classic McEliece)."},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "cryptography", "pqc", "cbom"], "security-severity": "6.5"},
    },
    {
        "id": "cbomscan/deprecated-crypto",
        "name": "DeprecatedCrypto",
        "shortDescription": {"text": "Deprecated or broken cryptographic primitive detected"},
        "fullDescription": {"text": "Legacy broken or deprecated primitives (MD5, SHA-1, DES, 3DES, RC4) should not be used for security-critical operations."},
        "help": {"text": "Replace broken primitives with AES-GCM/ChaCha20-Poly1305 and SHA-256/SHA-384/SHA-3 unless explicitly verified as a non-security checksum."},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "cryptography", "deprecated", "cbom"], "security-severity": "7.5"},
    },
    {
        "id": "cbomscan/non-hybrid-pqc",
        "name": "NonHybridPqcPosture",
        "shortDescription": {"text": "Binary lacks BSI-recommended hybrid PQC posture"},
        "fullDescription": {"text": "Flags binaries using asymmetric cryptography without a hybrid classical + post-quantum combination (classical-only quantum-vulnerable or PQC-only without classical backup)."},
        "help": {"text": "Adopt BSI-compliant hybrid schemes combining classical and PQC primitives (e.g. X25519 + ML-KEM-768, Ed25519 + ML-DSA) or combine lattice PQC with conservative families (SLH-DSA, HQC, Classic McEliece)."},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "cryptography", "pqc", "bsi-hybrid", "cbom"], "security-severity": "5.0"},
    },
]


def _first_occurrence_meta(comp):
    """Return (offset, byte_length, elf_section) from the first occurrence of comp."""
    occs = comp.get("evidence", {}).get("occurrences", [])
    if not occs:
        return 0, 1, None
    occ = occs[0]
    off = occ.get("offset", 0)
    blen, sec = 1, None
    ctx_raw = occ.get("additionalContext")
    if isinstance(ctx_raw, str):
        try:
            ctx = json.loads(ctx_raw)
            blen = max(len(bytes.fromhex(ctx.get("pattern_hex", ""))) or 1, 1)
            sec = ctx.get("elf_section")
        except (ValueError, TypeError):
            pass
    return off, blen, sec


def build_sarif(bom_entries):
    """Build a SARIF 2.1.0 log dict from an iterable of (artifact_path, bom) pairs."""
    results = []
    for label, bom in sorted(bom_entries, key=lambda x: x[0]):
        uri = label.replace("\\", "/")
        assets, _, _, pqc = _cbom_summary(bom)
        first_asym_off = 0
        for c in assets:
            name = c["name"]
            fam = _prop(c, "cbomscan:family")
            origin = _prop(c, "cbomscan:origin")
            note = _prop(c, "cbomscan:note")
            off, blen, sec = _first_occurrence_meta(c)
            loc = [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"byteOffset": off, "byteLength": blen}}}]
            if _prop(c, "cbomscan:quantum-vulnerable") == "true":
                if first_asym_off == 0:
                    first_asym_off = off
                rec = "Migrate to NIST PQC (ML-KEM/ML-DSA/SLH-DSA) or BSI hybrid (e.g. X25519MLKEM768)."
                results.append({
                    "ruleId": "cbomscan/quantum-vulnerable",
                    "level": "warning",
                    "message": {"text": f"{name} ({fam}, {origin}) detected at byte offset {off} in {uri}. {rec}"},
                    "locations": loc,
                    "properties": {"asset": name, "family": fam, "origin": origin, "byteOffset": off, "elfSection": sec, "recommendation": rec},
                })
            elif fam in PQC_FAMILIES and first_asym_off == 0:
                first_asym_off = off
            if name in DEPRECATED_ALGS or fam in DEPRECATED_ALGS:
                is_checksum_note = "nicht sicherheitsrelevant" in note
                rec = "Verify non-security checksum usage or replace with SHA-256/SHA-3/AES-GCM."
                results.append({
                    "ruleId": "cbomscan/deprecated-crypto",
                    "level": "warning" if is_checksum_note else "error",
                    "message": {"text": f"Deprecated primitive {name} ({origin}) detected at byte offset {off} in {uri}. {rec}"},
                    "locations": loc,
                    "properties": {"asset": name, "family": fam, "origin": origin, "byteOffset": off, "elfSection": sec, "recommendation": rec},
                })
        if pqc["posture"] not in ("hybrid-pqc", "symmetric-or-hash-only", "none"):
            rec = "Adopt BSI-recommended hybrid PQC (classical + PQC, e.g. X25519 + ML-KEM-768)."
            detail = f" ({pqc['pqc_note']})" if pqc["pqc_note"] else ""
            results.append({
                "ruleId": "cbomscan/non-hybrid-pqc",
                "level": "warning",
                "message": {"text": f"Binary {uri} has non-hybrid PQC posture '{pqc['posture']}'{detail}. {rec}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"byteOffset": first_asym_off, "byteLength": 1}}}],
                "properties": {
                    "pqcPosture": pqc["posture"],
                    "pqcDiversity": pqc["pqc_diversity"],
                    "pqcFamilies": pqc["pqc_families"],
                    "hybridReady": pqc["hybrid_ready"],
                    "recommendation": rec,
                },
            })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "cbomscan",
                    "version": VERSION,
                    "informationUri": "https://github.com/b6bs62fhys-jpg/cbomscan",
                    "rules": SARIF_RULES,
                },
            },
            "results": results,
        }],
    }


def write_sarif(bom_entries, sarif_path):
    """Write a SARIF 2.1.0 report to sarif_path."""
    os.makedirs(os.path.dirname(os.path.abspath(sarif_path)), exist_ok=True)
    with open(sarif_path, "w") as fh:
        json.dump(build_sarif(bom_entries), fh, indent=1)


def _evaluate_policy(policy, bom_entries):
    """Return a list of policy violation descriptions for (label, bom) entries."""
    if not policy or policy == "none":
        return []
    violations = []
    for label, bom in bom_entries:
        assets, vuln, _, pqc = _cbom_summary(bom)
        if policy == "quantum-vulnerable" and vuln:
            violations.append(f"{label}: quantum-vulnerable ({', '.join(vuln)})")
        elif policy == "non-hybrid" and pqc["posture"] not in ("hybrid-pqc", "symmetric-or-hash-only", "none"):
            violations.append(f"{label}: non-hybrid posture ({pqc['posture']})")
        elif policy == "deprecated":
            dep = [c["name"] for c in assets if c["name"] in DEPRECATED_ALGS or _prop(c, "cbomscan:family") in DEPRECATED_ALGS]
            if dep:
                violations.append(f"{label}: deprecated crypto ({', '.join(dep)})")
    return violations


def _enforce_policy(policy, bom_entries):
    """Exit with code 2 and a POLICY FAIL message on stderr if policy is violated."""
    violations = _evaluate_policy(policy, bom_entries)
    if violations:
        sample = "; ".join(violations[:10])
        more = f" (+{len(violations) - 10} more)" if len(violations) > 10 else ""
        print(f"POLICY FAIL ({policy}): {len(violations)} violation(s) — {sample}{more}", file=sys.stderr)
        sys.exit(2)


def cmd_scan(a):
    try:
        bom = scan(a.file)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    write_signed_cbom(bom, a.o, a.key)
    if getattr(a, "sarif", None):
        write_sarif([(a.file, bom)], a.sarif)
    assets, vuln, _, pqc = _cbom_summary(bom)
    print(f"{a.file}: {len(assets)} crypto assets, pqc-posture: {pqc['posture']}, quantum-vulnerable: {', '.join(vuln) or 'none found'}")
    _enforce_policy(getattr(a, "fail_on", "none"), [(a.file, bom)])


def _non_colliding_files(img_path, off):
    """List regular files from SquashFS (`unsquashfs -ll`) and return (keep, skipped_dups)."""
    r = subprocess.run(["unsquashfs", "-ll", "-o", str(off), img_path], capture_output=True, text=True)
    seen, keep, dups = set(), [], []
    for line in r.stdout.splitlines():
        if not line.startswith("-"):
            continue
        idx = line.find("squashfs-root/")
        if idx < 0:
            continue
        rel = line[idx + len("squashfs-root/"):]
        low = rel.lower()
        if low in seen:
            dups.append(rel)
        else:
            seen.add(low)
            keep.append(rel)
    return keep, dups


def _unsquashfs(img_path, dest_dir):
    """Find SquashFS magic in img_path and unpack it with unsquashfs. Returns (ok, warnings)."""
    with open(img_path, "rb") as fh:
        data = fh.read()
    off = data.find(b"hsqs")
    if off < 0:
        return False, []
    if shutil.which("unsquashfs") is None:
        raise RuntimeError("unsquashfs not found in PATH")
    warnings = []
    r = subprocess.run(["unsquashfs", "-q", "-o", str(off), "-d", dest_dir, img_path],
                       capture_output=True, text=True)
    if r.returncode != 0 and "already exists" in (r.stderr or ""):
        keep, dups = _non_colliding_files(img_path, off)
        if keep:
            shutil.rmtree(dest_dir, ignore_errors=True)
            with tempfile.NamedTemporaryFile("w", delete=False) as ef:
                ef.write("\n".join(keep) + "\n")
                ef_path = ef.name
            try:
                r = subprocess.run(["unsquashfs", "-q", "-o", str(off), "-d", dest_dir, "-ef", ef_path, img_path],
                                   capture_output=True, text=True)
            finally:
                os.unlink(ef_path)
            if dups:
                warnings.append(f"case-insensitive filesystem: skipped {len(dups)} colliding path(s) ({', '.join(dups[:5])})")
    if r.returncode != 0:
        err_lines = [ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()]
        reason = "; ".join(err_lines[-2:]) if err_lines else f"exit code {r.returncode}"
        warnings.append(f"unsquashfs exited with code {r.returncode}: {reason}")
    ok = os.path.isdir(dest_dir) and any(True for _ in os.walk(dest_dir))
    return ok, warnings


def _extract_image(target, tmpdir):
    """Return (directory_to_scan, warnings)."""
    if os.path.isdir(target):
        return target, []
    fs_dir = os.path.join(tmpdir, "fs")
    if tarfile.is_tarfile(target):
        tar_dir = os.path.join(tmpdir, "tar")
        os.makedirs(tar_dir, exist_ok=True)
        with tarfile.open(target, "r:*") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = os.path.normpath(m.name).lstrip("/")
                if rel.startswith("..") or os.path.isabs(rel):
                    continue
                out_p = os.path.join(tar_dir, rel)
                os.makedirs(os.path.dirname(out_p), exist_ok=True)
                with tf.extractfile(m) as src, open(out_p, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        for root_dir, _, files in os.walk(tar_dir):
            if "root" in files:
                cand = os.path.join(root_dir, "root")
                ok, warns = _unsquashfs(cand, fs_dir)
                if ok:
                    return fs_dir, warns
        return tar_dir, []
    ok, warns = _unsquashfs(target, fs_dir)
    if ok:
        return fs_dir, warns
    raise RuntimeError(f"cannot unpack firmware image: {target}" + (f" ({'; '.join(warns)})" if warns else ""))


def iter_elf_files(root_dir, errors=None):
    """Yield (relpath, fullpath) for all non-symlink ELF files under root_dir."""
    paths = []
    def _on_walk_error(exc):
        rel = os.path.relpath(exc.filename, root_dir) if exc.filename else "?"
        errors.append((rel, str(exc)))
    for r, _, files in os.walk(root_dir, followlinks=False, onerror=_on_walk_error if errors is not None else None):
        for fn in files:
            p = os.path.join(r, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) == b"\x7fELF":
                        paths.append((os.path.relpath(p, root_dir), p))
            except OSError as exc:
                if errors is not None:
                    errors.append((os.path.relpath(p, root_dir), str(exc)))
                continue
    return sorted(paths)


def cmd_scan_image(a):
    os.makedirs(a.o, exist_ok=True)
    cbom_dir = os.path.join(a.o, "cboms")
    os.makedirs(cbom_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        scan_root, unpack_warnings = _extract_image(a.target, tmpdir)
        for w in unpack_warnings:
            print(f"WARNING: image partially unpacked ({w})", file=sys.stderr)
        skipped = []
        elfs = iter_elf_files(scan_root, skipped)
        for rel, reason in skipped:
            print(f"WARNING: skipped {rel} ({reason})", file=sys.stderr)
        rows = []
        bom_entries = []
        contains_counts = {}
        uses_counts = {}
        qvuln_counts = {}
        posture_counts = {}
        for rel, full in elfs:
            try:
                bom = scan(full)
            except Exception as exc:
                skipped.append((rel, str(exc)))
                print(f"WARNING: skipped {rel} ({exc})", file=sys.stderr)
                continue
            safe_name = rel.replace(os.sep, "__").replace(" ", "_") + ".cbom.json"
            cbom_path = os.path.join(cbom_dir, safe_name)
            write_signed_cbom(bom, cbom_path, a.key)
            bom_entries.append((rel, bom))
            assets, vuln, needs, pqc = _cbom_summary(bom)
            contains = [c["name"] for c in assets if _prop(c, "cbomscan:origin") == "enthält"]
            uses = [c["name"] for c in assets if _prop(c, "cbomscan:origin") == "nutzt"]
            notes = [f"{c['name']}: {_prop(c, 'cbomscan:note')}" for c in assets if _prop(c, "cbomscan:note")]
            if pqc["pqc_note"]:
                notes.append(pqc["pqc_note"])
            for name in contains:
                contains_counts[name] = contains_counts.get(name, 0) + 1
            for name in uses:
                uses_counts[name] = uses_counts.get(name, 0) + 1
            for q in vuln:
                qvuln_counts[q] = qvuln_counts.get(q, 0) + 1
            posture_counts[pqc["posture"]] = posture_counts.get(pqc["posture"], 0) + 1
            rows.append({
                "file": rel,
                "crypto_assets": len(assets),
                "contains": "; ".join(contains),
                "uses": "; ".join(uses),
                "algorithms": "; ".join(c["name"] for c in assets),
                "quantum_vulnerable_count": len(vuln),
                "quantum_vulnerable": "; ".join(vuln),
                "pqc_posture": pqc["posture"],
                "hybrid_ready": pqc["hybrid_ready"],
                "pqc_families": "" if pqc["pqc_families"] == "none" else pqc["pqc_families"],
                "notes": "; ".join(notes),
                "needs": "; ".join(needs),
                "cbom_file": os.path.join("cboms", safe_name),
            })
    csv_path = os.path.join(a.o, "summary.csv")
    with open(csv_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["file", "crypto_assets", "contains", "uses", "algorithms", "quantum_vulnerable_count", "quantum_vulnerable", "pqc_posture", "hybrid_ready", "pqc_families", "notes", "needs", "cbom_file"])
        w.writeheader()
        w.writerows(rows)
    md_path = os.path.join(a.o, "summary.md")
    target_name = os.path.basename(os.path.abspath(a.target))
    n_contains = sum(1 for r in rows if r["contains"])
    n_uses_only = sum(1 for r in rows if not r["contains"] and r["uses"])
    lines = [f"# cbomscan image summary: `{target_name}`", ""]
    if unpack_warnings:
        lines.append("> **WARNING: Image only partially unpacked:** " + " | ".join(unpack_warnings))
        lines.append("")
    if skipped:
        sample = ", ".join(f"`{rel}` ({err})" for rel, err in skipped[:10])
        more = f" (+{len(skipped) - 10} more)" if len(skipped) > 10 else ""
        lines.append(f"> **WARNING: Skipped {len(skipped)} unreadable/failed file(s):** {sample}{more}")
        lines.append("")
    lines += [
        f"- ELF files scanned: **{len(rows)}**",
        f"- ELF files with crypto findings: **{sum(1 for r in rows if r['crypto_assets'] > 0)}** (enthält selbst: **{n_contains}**, nutzt nur über DT_NEEDED: **{n_uses_only}**)",
        f"- Algorithm counts (enthält / selbst im Programm): {', '.join(f'{k}: {v}' for k, v in sorted(contains_counts.items())) or 'none'}",
        f"- Algorithm counts (nutzt / nur über DT_NEEDED): {', '.join(f'{k}: {v}' for k, v in sorted(uses_counts.items())) or 'none'}",
        f"- Quantum-vulnerable counts (files): {', '.join(f'{k}: {v}' for k, v in sorted(qvuln_counts.items())) or 'none'}",
        f"- PQC posture counts (files): {', '.join(f'{k}: {v}' for k, v in sorted(posture_counts.items())) or 'none'}",
        "",
        "| File | Crypto assets | Enthält | Nutzt (DT_NEEDED) | Quantum-vulnerable | PQC-Posture | Hinweise | Needs |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        if r["crypto_assets"] > 0 or r["needs"]:
            lines.append(f"| `{r['file']}` | {r['crypto_assets']} | {r['contains'] or '–'} | {r['uses'] or '–'} | {r['quantum_vulnerable'] or '–'} | {r['pqc_posture']} | {r['notes'] or '–'} | {r['needs'] or '–'} |")
    with open(md_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    if getattr(a, "sarif", None):
        write_sarif(bom_entries, a.sarif)
    skip_note = f", skipped: {len(skipped)}" if skipped else ""
    print(f"{target_name}: {len(rows)} ELF files, {sum(1 for r in rows if r['crypto_assets'] > 0)} with crypto (enthält: {n_contains}, nur nutzt: {n_uses_only}){skip_note}, summary in {a.o}")
    _enforce_policy(getattr(a, "fail_on", "none"), bom_entries)


def _verify_occurrence(data, occ):
    """Return True iff occ carries valid, in-bounds evidence matching data."""
    off = occ.get("offset")
    ctx_raw = occ.get("additionalContext")
    if isinstance(off, bool) or not isinstance(off, int) or off < 0 or not isinstance(ctx_raw, str):
        return False
    try:
        ctx = json.loads(ctx_raw)
        pat_hex = ctx["pattern_hex"]
        if not isinstance(pat_hex, str) or not pat_hex:
            return False
        pat = bytes.fromhex(pat_hex)
    except (ValueError, KeyError, TypeError):
        return False
    if not pat or off + len(pat) > len(data) or data[off:off + len(pat)] != pat:
        return False
    sym = occ.get("symbol")
    if sym is not None and (not isinstance(sym, str) or sym.encode() != pat):
        return False
    return True


def cmd_verify(a):
    try:
        with open(a.cbom) as fh:
            bom = json.load(fh)
        with open(a.cbom + ".sig") as fh:
            s = json.load(fh)
        with open(a.target, "rb") as fh:
            data = fh.read()
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    ok = True
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(s["publicKey"])).verify(base64.b64decode(s["signature"]), canon(bom))
        print("signature: OK")
    except Exception:
        print("signature: INVALID"); ok = False
    want = bom["metadata"]["component"]["hashes"][0]["content"]
    if hashlib.sha256(data).hexdigest() != want:
        print("target hash: MISMATCH"); ok = False
    else:
        print("target hash: OK")
    bad = tot = 0
    for c in bom["components"]:
        for o in c.get("evidence", {}).get("occurrences", []):
            tot += 1
            if not _verify_occurrence(data, o):
                bad += 1; print("evidence FAIL:", c.get("name", "?"), o.get("offset"))
    print(f"evidence: {tot - bad}/{tot} re-checked against the bytes")
    sys.exit(0 if ok and bad == 0 else 1)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="cbomscan",
        description="Find cryptography in binaries/firmware and emit signed CycloneDX 1.6 CBOMs.",
    )
    ap.add_argument("--version", action="version", version=f"cbomscan {VERSION}")
    sp = ap.add_subparsers(dest="c", required=True)
    s = sp.add_parser("scan")
    s.add_argument("file")
    s.add_argument("-o", required=True)
    s.add_argument("--key", default="signing.pem")
    s.add_argument("--fail-on", choices=POLICY_CHOICES, default="none")
    s.add_argument("--sarif", help="Write an additional SARIF 2.1.0 report to this path")
    s.set_defaults(f=cmd_scan)
    si = sp.add_parser("scan-image")
    si.add_argument("target")
    si.add_argument("-o", required=True)
    si.add_argument("--key", default="signing.pem")
    si.add_argument("--fail-on", choices=POLICY_CHOICES, default="none")
    si.add_argument("--sarif", help="Write an additional SARIF 2.1.0 report to this path")
    si.set_defaults(f=cmd_scan_image)
    v = sp.add_parser("verify")
    v.add_argument("cbom")
    v.add_argument("--target", required=True)
    v.set_defaults(f=cmd_verify)
    a = ap.parse_args(argv)
    a.f(a)


if __name__ == "__main__":
    main()
