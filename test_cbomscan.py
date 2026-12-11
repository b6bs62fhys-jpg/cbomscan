import json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__)); S = os.path.join(HERE, "cbomscan.py")
def run(*a): return subprocess.run([sys.executable, "-I", S, *a], capture_output=True, text=True)
def test_roundtrip_and_tamper():
    d = tempfile.mkdtemp(); t = os.path.join(d, "fw.bin"); o = os.path.join(d, "o.json"); k = os.path.join(d, "k.pem")
    blob = b"\x00" * 64 + bytes.fromhex("06092a864886f70d010101") + b"\x00" * 32 + bytes.fromhex("0609608648016503040402") + b"\x00" * 16
    open(t, "wb").write(blob)
    assert run("scan", t, "-o", o, "--key", k).returncode == 0
    names = {c["name"] for c in json.load(open(o))["components"]}
    assert {"RSA", "ML-KEM-768"} <= names and "AES" not in names
    assert run("verify", o, "--target", t).returncode == 0
    open(t, "wb").write(blob.replace(bytes.fromhex("2a864886f70d010101"), b"\x11" * 9))
    assert run("verify", o, "--target", t).returncode != 0  # target changed -> must fail
def test_cbom_edit_detected():
    d = tempfile.mkdtemp(); t = os.path.join(d, "f"); o = os.path.join(d, "o.json"); k = os.path.join(d, "k.pem")
    open(t, "wb").write(bytes.fromhex("06092a864886f70d010101"))
    run("scan", t, "-o", o, "--key", k)
    s = open(o).read().replace('"rsaEncryption"', 'x'); b = json.load(open(o)); b["components"][0]["name"] = "AES"; json.dump(b, open(o, "w"))
    assert run("verify", o, "--target", t).returncode != 0

import shutil, pytest
@pytest.mark.skipif(sys.platform != "linux" or shutil.which("gcc") is None, reason="needs Linux gcc (ELF output)")
def test_works_without_section_headers():
    """Firmware builds (e.g. OpenWrt sstrip) drop section headers; symbols and DT_NEEDED must still be found."""
    d = tempfile.mkdtemp(); c = os.path.join(d, "a.c"); so = os.path.join(d, "liba.so"); o = os.path.join(d, "o.json"); k = os.path.join(d, "k.pem")
    open(c, "w").write("int mbedtls_aes_setkey_enc(void*a){return 0;}\nint mbedtls_rsa_pkcs1_sign(void*a){return 0;}\n")
    assert subprocess.run(["gcc", "-shared", "-fPIC", "-Wl,--no-as-needed", "-o", so, c, "-lm"]).returncode == 0
    b = bytearray(open(so, "rb").read())
    b[0x28:0x30] = b"\0" * 8; b[0x3a:0x40] = b"\0" * 6   # e_shoff, e_shentsize, e_shnum, e_shstrndx
    open(so, "wb").write(b)
    assert run("scan", so, "-o", o, "--key", k).returncode == 0
    names = {x["name"] for x in json.load(open(o))["components"]}
    assert {"AES", "RSA"} <= names and "needs libm.so.6" in names
    assert run("verify", o, "--target", so).returncode == 0

def test_scan_image_dir():
    d = tempfile.mkdtemp(); sub = os.path.join(d, "usr", "lib"); os.makedirs(sub)
    elf = os.path.join(sub, "libcrypto.so"); non = os.path.join(sub, "readme.txt"); out = os.path.join(d, "out"); k = os.path.join(d, "k.pem")
    open(elf, "wb").write(b"\x7fELF" + b"\x00" * 60 + bytes.fromhex("06092a864886f70d010101"))
    open(non, "wb").write(b"not an elf " + bytes.fromhex("06092a864886f70d010101"))
    assert run("scan-image", d, "-o", out, "--key", k).returncode == 0
    assert os.path.exists(os.path.join(out, "summary.csv"))
    assert os.path.exists(os.path.join(out, "summary.md"))
    cbom = os.path.join(out, "cboms", "usr__lib__libcrypto.so.cbom.json")
    assert os.path.exists(cbom) and os.path.exists(cbom + ".sig")
    assert run("verify", cbom, "--target", elf).returncode == 0

def test_strongswan_and_kernel_rules():
    import sys as _sys
    _sys.path.insert(0, HERE)
    import cbomscan
    for sym, want in [
        ("aes_crypter_create", "AES"),
        ("des_crypter_create", "DES"),
        ("hmac_plugin_create", "HMAC"),
        ("x509_cert_load", "X.509"),
        ("libcharon_init", "IPsec/IKEv2"),
        ("chacha_crypt_arch", "ChaCha20"),
        ("poly1305_init_arch", "Poly1305"),
        ("crypto_register_skciphers", "Linux-Kernel-Crypto-API"),
        ("uclient_http_set_ssl_ctx", "TLS"),
    ]:
        out = []
        cbomscan._match_sym(sym, 0, "defined", set(), out)
        assert out and out[0][0] == want, (sym, out)

def test_origin_noncrypto_kmods_and_libubox_md5():
    import sys as _sys
    _sys.path.insert(0, HERE)
    import cbomscan
    d = tempfile.mkdtemp()
    for fn in ("crc32c_generic.ko", "crypto_null.ko"):
        p = os.path.join(d, fn)
        open(p, "wb").write(b"\x7fELF" + b"\x00" * 32 + b"crypto_register_shash")
        bom = cbomscan.scan(p)
        assert [c for c in bom["components"] if c["type"] == "cryptographic-asset"] == []
    p_bytes = os.path.join(d, "a.bin")
    open(p_bytes, "wb").write(bytes.fromhex("06092a864886f70d010101"))
    b = cbomscan.scan(p_bytes)
    assert cbomscan._prop(b["components"][0], "cbomscan:origin") == "enthält"
    orig_needed = cbomscan.elf_needed
    orig_syms = cbomscan.elf_symbols
    try:
        cbomscan.elf_needed = lambda _p: [("libssl.so.3", 0)]
        cbomscan.elf_symbols = lambda _p: []
        p_use = os.path.join(d, "use.elf")
        open(p_use, "wb").write(b"\x7fELF\x00\x00\x00\x00libssl.so.3")
        b_use = cbomscan.scan(p_use)
        tls = [c for c in b_use["components"] if c["name"] == "TLS"][0]
        assert cbomscan._prop(tls, "cbomscan:origin") == "nutzt"
        cbomscan.elf_needed = lambda _p: []
        cbomscan.elf_symbols = lambda _p: [("MD5", "MD5", "hash", False, 0, "md5_begin", "defined")]
        p_md5 = os.path.join(d, "libubox.so")
        open(p_md5, "wb").write(b"\x7fELF\x00\x00\x00\x00md5_begin")
        b_md5 = cbomscan.scan(p_md5)
        md5c = [c for c in b_md5["components"] if c["name"] == "MD5"][0]
        assert cbomscan._prop(md5c, "cbomscan:note") == "Prüfsumme, nicht sicherheitsrelevant genutzt"
    finally:
        cbomscan.elf_needed = orig_needed
        cbomscan.elf_symbols = orig_syms


import struct
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import cbomscan


def _build_synthetic_elf(is64=True, le=True, with_sections=False, hash_mode="dt_hash", symbols=(), needed=()):
    """Build a minimal valid 32/64-bit LE/BE ELF binary in memory (optionally stripped of section headers)."""
    end = "<" if le else ">"
    w = 8 if is64 else 4
    eh_sz = 64 if is64 else 52
    ph_sz = 56 if is64 else 32
    sh_sz = 64 if is64 else 40
    base_va = 0x10000

    # String table (.dynstr)
    strtab = bytearray(b"\x00")
    sym_offs = []
    for name, defined in symbols:
        sym_offs.append((len(strtab), defined))
        strtab.extend(name.encode("ascii") + b"\x00")
    need_offs = []
    for lib in needed:
        need_offs.append(len(strtab))
        strtab.extend(lib.encode("ascii") + b"\x00")

    # Symbol table (.dynsym): entry 0 is STN_UNDEF
    ent_sz = 24 if is64 else 16
    symtab = bytearray(b"\x00" * ent_sz)
    for st_name, defined in sym_offs:
        shndx = 1 if defined else 0
        if is64:
            symtab.extend(struct.pack(f"{end}IBBHQQ", st_name, 0x12, 0, shndx, 0, 0))
        else:
            symtab.extend(struct.pack(f"{end}IIIBBH", st_name, 0, 0, 0x12, 0, shndx))
    num_syms = 1 + len(sym_offs)

    # Place .dynsym immediately followed by .dynstr so strtab-symtab fallback works too
    dynsym_off = eh_sz + 2 * ph_sz
    dynstr_off = dynsym_off + len(symtab)
    cur = (dynstr_off + len(strtab) + 7) & ~7

    hash_off = cur
    hash_bytes = b""
    if hash_mode == "dt_hash":
        hash_bytes = struct.pack(f"{end}II", 1, num_syms) + b"\x00" * (4 * (1 + num_syms))
    elif hash_mode == "gnu_hash":
        bloom_word = b"\x00" * w
        bucket = struct.pack(f"{end}I", 1 if num_syms > 1 else 0)
        chains = b"".join(
            struct.pack(f"{end}I", 1 if i == num_syms - 1 else 0)
            for i in range(1, num_syms)
        )
        hash_bytes = struct.pack(f"{end}IIII", 1, 1, 1, 0) + bloom_word + bucket + chains

    dyn_off = (hash_off + len(hash_bytes) + 7) & ~7
    dyn_entries = [(1, o) for o in need_offs]
    dyn_entries.append((5, base_va + dynstr_off))  # DT_STRTAB
    dyn_entries.append((6, base_va + dynsym_off))  # DT_SYMTAB
    if hash_mode == "dt_hash":
        dyn_entries.append((4, base_va + hash_off))
    elif hash_mode == "gnu_hash":
        dyn_entries.append((0x6ffffef5, base_va + hash_off))
    dyn_entries.append((0, 0))  # DT_NULL
    dyn_fmt = f"{end}QQ" if is64 else f"{end}II"
    dyn_bytes = b"".join(struct.pack(dyn_fmt, k, v) for k, v in dyn_entries)
    load_sz = dyn_off + len(dyn_bytes)

    shstr = b"\x00.dynsym\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    shstr_off = load_sz
    shoff = (shstr_off + len(shstr) + 7) & ~7 if with_sections else 0
    shnum = 5 if with_sections else 0
    shstrndx = 4 if with_sections else 0

    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if le else 2, 1, 0]) + b"\x00" * 8
    if is64:
        ehdr = ident + struct.pack(
            f"{end}HHIQQQIHHHHHH", 3, 62, 1, 0, eh_sz, shoff, 0, eh_sz, ph_sz, 2,
            sh_sz if with_sections else 0, shnum, shstrndx,
        )
        ph_load = struct.pack(f"{end}IIQQQQQQ", 1, 5, 0, base_va, base_va, load_sz, load_sz, 0x1000)
        ph_dyn = struct.pack(f"{end}IIQQQQQQ", 2, 6, dyn_off, base_va + dyn_off, base_va + dyn_off, len(dyn_bytes), len(dyn_bytes), 8)
    else:
        ehdr = ident + struct.pack(
            f"{end}HHIIIIIHHHHHH", 3, 40, 1, 0, eh_sz, shoff, 0, eh_sz, ph_sz, 2,
            sh_sz if with_sections else 0, shnum, shstrndx,
        )
        ph_load = struct.pack(f"{end}IIIIIIII", 1, 0, base_va, base_va, load_sz, load_sz, 5, 0x1000)
        ph_dyn = struct.pack(f"{end}IIIIIIII", 2, dyn_off, base_va + dyn_off, base_va + dyn_off, len(dyn_bytes), len(dyn_bytes), 6, 8)

    buf = bytearray(ehdr + ph_load + ph_dyn)
    buf.extend(symtab)
    buf.extend(strtab)
    buf.extend(b"\x00" * (hash_off - len(buf)))
    buf.extend(hash_bytes)
    buf.extend(b"\x00" * (dyn_off - len(buf)))
    buf.extend(dyn_bytes)
    if with_sections:
        buf.extend(shstr)
        buf.extend(b"\x00" * (shoff - len(buf)))
        def _sh(nm, tp, fl, va, off, sz, lk, al, es):
            if is64:
                return struct.pack(f"{end}IIQQQQIIQQ", nm, tp, fl, va, off, sz, lk, 0, al, es)
            return struct.pack(f"{end}IIIIIIIIII", nm, tp, fl, va, off, sz, lk, 0, al, es)
        buf.extend(_sh(0, 0, 0, 0, 0, 0, 0, 0, 0))
        buf.extend(_sh(1, 11, 2, base_va + dynsym_off, dynsym_off, len(symtab), 2, w, ent_sz))
        buf.extend(_sh(9, 3, 2, base_va + dynstr_off, dynstr_off, len(strtab), 0, 1, 0))
        buf.extend(_sh(17, 6, 3, base_va + dyn_off, dyn_off, len(dyn_bytes), 2, w, 2 * w))
        buf.extend(_sh(26, 3, 0, 0, shstr_off, len(shstr), 0, 1, 0))
    return bytes(buf)


def _build_reloc_symtab_elf(symbols=()):
    """Build a minimal 64-bit LE ELF with .symtab (like a kernel .ko module, no PT_DYNAMIC)."""
    strtab = bytearray(b"\x00")
    symtab = bytearray(b"\x00" * 24)
    for name, defined in symbols:
        st_name = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        symtab.extend(struct.pack("<IBBHQQ", st_name, 0x12, 0, 1 if defined else 0, 0, 0))
    shstr = b"\x00.symtab\x00.strtab\x00.shstrtab\x00"
    sym_off = 64
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 3)
    buf = bytearray(ehdr + symtab + strtab + shstr)
    buf.extend(b"\x00" * (shoff - len(buf)))
    def _sh(nm, tp, off, sz, lk, al, es):
        return struct.pack("<IIQQQQIIQQ", nm, tp, 0, 0, off, sz, lk, 0, al, es)
    buf.extend(_sh(0, 0, 0, 0, 0, 0, 0))
    buf.extend(_sh(1, 2, sym_off, len(symtab), 2, 8, 24))
    buf.extend(_sh(9, 3, str_off, len(strtab), 0, 1, 0))
    buf.extend(_sh(17, 3, shstr_off, len(shstr), 0, 1, 0))
    return bytes(buf)


def test_low_level_binary_helpers():
    assert cbomscan.find_all(b"ababa", b"aba") == [0, 2]
    assert cbomscan.find_all(b"aaaaa", b"a", limit=2) == [0, 1]
    assert cbomscan.find_all(b"xyz", b"q") == []
    assert cbomscan._u(b"\x01\x02\x03\x04", 0, 4, True) == 0x04030201
    assert cbomscan._u(b"\x01\x02\x03\x04", 0, 4, False) == 0x01020304
    assert cbomscan._cstr(b"\x00hello\x00world", 1) == "hello"
    assert cbomscan._cstr(b"unterminated", 0) == ""
    assert cbomscan._cstr(b"\x00abc", 0) == ""
    assert cbomscan._cstr(b"hi\xff!\x00", 0) == "hi\ufffd!"
    secs = [(10, 20, ".text"), (20, 40, ".rodata")]
    assert cbomscan.section_of(secs, 10) == ".text"
    assert cbomscan.section_of(secs, 19) == ".text"
    assert cbomscan.section_of(secs, 20) == ".rodata"
    assert cbomscan.section_of(secs, 40) is None
    assert cbomscan.section_of([], 0) is None
    assert cbomscan.canon({"b": 1, "a": 2}) == cbomscan.canon({"a": 2, "b": 1}) == b'{"a":2,"b":1}'


@pytest.mark.parametrize("is64,le,with_sections,hash_mode", [
    (True, True, False, "dt_hash"),
    (True, False, False, "gnu_hash"),
    (False, True, False, "none"),
    (False, False, True, "dt_hash"),
    (True, True, True, "gnu_hash"),
])
def test_synthetic_elf_parsers_cross_platform(tmp_path, is64, le, with_sections, hash_mode):
    blob = _build_synthetic_elf(
        is64=is64, le=le, with_sections=with_sections, hash_mode=hash_mode,
        symbols=[("mbedtls_aes_encrypt", True), ("RSA_sign", False), ("helper_noop", True)],
        needed=["libssl.so.3", "liboqs.so.0"],
    )
    p = tmp_path / f"mod_{is64}_{le}_{with_sections}_{hash_mode}.so"
    p.write_bytes(blob)

    d = cbomscan.elf_dynamic(str(p))
    assert d is not None and d["is64"] == is64 and d["le"] == le
    assert cbomscan._symcount(d) == 4  # STN_UNDEF + 3 symbols

    syms = cbomscan.elf_symbols(str(p))
    by_sym = {s[5]: (s[0], s[6], s[4]) for s in syms}
    assert by_sym["mbedtls_aes_encrypt"][:2] == ("AES", "defined")
    assert by_sym["RSA_sign"][:2] == ("RSA", "imported")
    assert "helper_noop" not in by_sym

    needed = cbomscan.elf_needed(str(p))
    assert [n for n, _ in needed] == ["libssl.so.3", "liboqs.so.0"]

    secs, stripped = cbomscan.elf_info(str(p))
    assert stripped is True
    sec_names = {n for _, _, n in secs}
    if with_sections:
        assert ".dynstr" in sec_names
    else:
        assert any(n.startswith("segment:LOAD:") for n in sec_names)

    # Full scan + verify roundtrip must pass on every architecture variant
    out = tmp_path / "out.cbom.json"
    key = tmp_path / "k.pem"
    assert run("scan", str(p), "-o", str(out), "--key", str(key)).returncode == 0
    assert run("verify", str(out), "--target", str(p)).returncode == 0


def test_elf_symtab_ko_and_invalid_elf_parsers(tmp_path):
    ko = tmp_path / "wg_test.ko"
    ko.write_bytes(_build_reloc_symtab_elf([("wg_init", True), ("crypto_register_shash", False)]))
    assert cbomscan.elf_dynamic(str(ko)) is None
    assert cbomscan.elf_needed(str(ko)) == []
    syms = cbomscan.elf_symbols(str(ko))
    assert {(s[0], s[5], s[6]) for s in syms} == {
        ("WireGuard", "wg_init", "defined"),
        ("Linux-Kernel-Crypto-API", "crypto_register_shash", "imported"),
    }
    secs, stripped = cbomscan.elf_info(str(ko))
    assert stripped is False and any(n == ".strtab" for _, _, n in secs)

    bad = tmp_path / "not_elf.bin"
    bad.write_bytes(b"plain text blob")
    assert cbomscan.elf_dynamic(str(bad)) is None
    assert cbomscan.elf_symbols(str(bad)) == []
    assert cbomscan.elf_needed(str(bad)) == []
    assert cbomscan.elf_info(str(bad)) == ([], None)
    assert cbomscan._symcount({"data": b"", "le": True, "is64": True, "tags": {}, "off": lambda _v: None, "w": 8}) == 0


def test_crypto_properties_and_pqc_readiness_units():
    assert cbomscan._build_crypto_properties("X.509", "X.509", "certificate") == {
        "assetType": "certificate", "certificateProperties": {"certificateFormat": "X.509"},
    }
    assert cbomscan._build_crypto_properties("IPsec/IKEv2", "IPsec", "protocol") == {
        "assetType": "protocol", "protocolProperties": {"type": "ipsec"},
    }
    assert cbomscan._build_crypto_properties("WireGuard", "WireGuard", "protocol") == {
        "assetType": "protocol", "protocolProperties": {"type": "other"},
    }
    assert cbomscan._build_crypto_properties("SSH", "SSH", "protocol") == {
        "assetType": "protocol", "protocolProperties": {"type": "ssh"},
    }
    assert cbomscan._build_crypto_properties("Custom", "Custom", "invalid-enum") == {
        "assetType": "algorithm", "algorithmProperties": {"primitive": "other"},
    }

    assert cbomscan._assess_pqc_readiness({})["posture"] == "none"
    assert cbomscan._assess_pqc_readiness({
        "AES": {"family": "AES", "primitive": "block-cipher", "qvuln": False, "ev": []},
    })["posture"] == "symmetric-or-hash-only"
    assert cbomscan._assess_pqc_readiness({
        "RSA": {"family": "RSA", "primitive": "pke", "qvuln": True, "ev": []},
    })["posture"] == "quantum-vulnerable"

    r_lat = cbomscan._assess_pqc_readiness({
        "ML-KEM": {"family": "ML-KEM", "primitive": "kem", "qvuln": False, "ev": []},
    })
    assert r_lat["posture"] == "pqc-only" and r_lat["pqc_diversity"] == "lattice-only" and not r_lat["hybrid_ready"]

    r_cons = cbomscan._assess_pqc_readiness({
        "Classic-McEliece": {"family": "Classic-McEliece", "primitive": "kem", "qvuln": False, "ev": []},
    })
    assert r_cons["posture"] == "pqc-only" and r_cons["pqc_diversity"] == "conservative-only"

    r_hyb = cbomscan._assess_pqc_readiness({
        "X25519": {"family": "ECDH", "primitive": "key-agree", "qvuln": True, "ev": []},
        "ML-KEM-768": {"family": "ML-KEM", "primitive": "kem", "qvuln": False, "ev": []},
        "SLH-DSA": {"family": "SLH-DSA", "primitive": "signature", "qvuln": False, "ev": []},
    })
    assert r_hyb["posture"] == "hybrid-pqc" and r_hyb["hybrid_ready"] is True and r_hyb["pqc_diversity"] == "multi-family"

    r_str_hyb = cbomscan._assess_pqc_readiness({
        "ML-KEM": {"family": "ML-KEM", "primitive": "kem", "qvuln": False, "ev": [{"note": "string X25519MLKEM768"}]},
    })
    assert r_str_hyb["posture"] == "hybrid-pqc" and r_str_hyb["hybrid_ready"] is True and "ECDH" in r_str_hyb["classical_asymmetric_families"]


def test_read_target_file_and_cmd_scan_errors(tmp_path):
    missing = tmp_path / "missing.bin"
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    sub = tmp_path / "subdir"
    sub.mkdir()
    broken = tmp_path / "broken.link"
    os.symlink(str(missing), str(broken))

    with pytest.raises(FileNotFoundError):
        cbomscan.read_target_file(str(missing))
    with pytest.raises(ValueError):
        cbomscan.read_target_file(str(sub))
    with pytest.raises(ValueError):
        cbomscan.read_target_file(str(empty))
    with pytest.raises(FileNotFoundError):
        cbomscan.read_target_file(str(broken))

    for bad_path in (missing, sub, empty, broken):
        out = tmp_path / f"out_{bad_path.name}.cbom.json"
        key = tmp_path / f"key_{bad_path.name}.pem"
        r = run("scan", str(bad_path), "-o", str(out), "--key", str(key))
        assert r.returncode == 1 and "ERROR:" in r.stderr
        assert not out.exists() and not (tmp_path / (out.name + ".sig")).exists() and not key.exists()


def test_scan_image_skips_unreadable_and_failing_files(tmp_path):
    import csv, io, stat, types
    from contextlib import redirect_stderr, redirect_stdout

    fw = tmp_path / "fw"
    sub_ok = fw / "usr" / "lib"
    sub_bad = fw / "etc" / "secret"
    sub_ok.mkdir(parents=True)
    sub_bad.mkdir(parents=True)
    good_elf = sub_ok / "libgood.so"
    unreadable = sub_ok / "unreadable.so"
    good_elf.write_bytes(b"\x7fELF" + b"\x00" * 60 + bytes.fromhex("06092a864886f70d010101"))
    unreadable.write_bytes(b"\x7fELF" + b"\x00" * 60)
    os.chmod(unreadable, 0)
    os.chmod(sub_bad, 0)
    out = tmp_path / "out_perm"
    key = tmp_path / "k.pem"
    try:
        r = run("scan-image", str(fw), "-o", str(out), "--key", str(key))
        assert r.returncode == 0
        assert "WARNING: skipped" in r.stderr and "unreadable.so" in r.stderr
        assert "skipped: 2" in r.stdout
        assert (out / "cboms" / "usr__lib__libgood.so.cbom.json").exists()
        md = (out / "summary.md").read_text()
        assert "ELF files scanned: **1**" in md and "Skipped 2 unreadable/failed file(s)" in md
    finally:
        os.chmod(unreadable, stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(sub_bad, stat.S_IRWXU)

    # Mid-batch exception inside scan() must skip only the failing binary
    fw2 = tmp_path / "fw2"
    fw2.mkdir()
    (fw2 / "a_ok.so").write_bytes(b"\x7fELF" + b"\x00" * 60 + bytes.fromhex("06092a864886f70d010101"))
    (fw2 / "b_bad.so").write_bytes(b"\x7fELF" + b"\x00" * 60)
    out2 = tmp_path / "out_mid"
    orig_scan = cbomscan.scan
    def _flaky_scan(path):
        if path.endswith("b_bad.so"):
            raise ValueError("simulated corrupt binary")
        return orig_scan(path)
    cbomscan.scan = _flaky_scan
    buf_out, buf_err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            cbomscan.cmd_scan_image(types.SimpleNamespace(target=str(fw2), o=str(out2), key=str(key)))
    finally:
        cbomscan.scan = orig_scan
    assert "WARNING: skipped b_bad.so (simulated corrupt binary)" in buf_err.getvalue()
    assert (out2 / "cboms" / "a_ok.so.cbom.json").exists()
    assert not (out2 / "cboms" / "b_bad.so.cbom.json").exists()
    rows = list(csv.DictReader((out2 / "summary.csv").open()))
    assert len(rows) == 1 and rows[0]["file"] == "a_ok.so"


def test_verify_occurrence_and_cmd_verify_tamper_protection(tmp_path):
    sample = b"\x00\x01ABCD\x02\x03"
    good_occ = cbomscan._make_occurrence("f.bin", 2, "symbol", b"ABCD".hex(), "dynsym defined ABCD", ".dynstr", symbol="ABCD")
    assert cbomscan._verify_occurrence(sample, good_occ) is True
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": 2}) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": 2, "additionalContext": json.dumps({"pattern_hex": ""})}) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": -2, "additionalContext": json.dumps({"pattern_hex": b"\x02\x03".hex()})}) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": True, "additionalContext": json.dumps({"pattern_hex": b"\x01".hex()})}) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": 6, "additionalContext": json.dumps({"pattern_hex": b"\x02\x03\x04".hex()})}) is False
    assert cbomscan._verify_occurrence(sample, dict(good_occ, symbol="WXYZ")) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": 2, "additionalContext": "not-json"}) is False
    assert cbomscan._verify_occurrence(sample, {"location": "f.bin", "offset": 2, "additionalContext": "[]"}) is False

    # CLI verify checks: missing files + tampered .sig + tampered CBOM
    t = tmp_path / "target.bin"
    o = tmp_path / "t.cbom.json"
    sig = tmp_path / "t.cbom.json.sig"
    k = tmp_path / "k.pem"
    t.write_bytes(b"\x00" * 16 + bytes.fromhex("06092a864886f70d010101"))
    assert run("scan", str(t), "-o", str(o), "--key", str(k)).returncode == 0
    assert run("verify", str(o), "--target", str(t)).returncode == 0

    sig_orig = sig.read_text()
    sig_obj = json.loads(sig_orig)
    sig_obj["signature"] = "AAAA" + sig_obj["signature"][4:]
    sig.write_text(json.dumps(sig_obj))
    r_sig = run("verify", str(o), "--target", str(t))
    assert r_sig.returncode == 1 and "signature: INVALID" in r_sig.stdout
    sig.write_text(sig_orig)

    r_miss = run("verify", str(tmp_path / "nonexistent.json"), "--target", str(t))
    assert r_miss.returncode == 1 and "ERROR:" in r_miss.stderr


def test_pqc_families_false_positives_and_hybrid_posture(tmp_path):
    import csv

    # 1. All 6 PQC families via NTT tables (LE & BE), FIPS 205 OIDs, and ASCII strings
    p_all = tmp_path / "pqc_all.bin"
    p_all.write_bytes(b"\x00".join([
        bytes.fromhex("ecfb0afd99fe13fad5058e051f01ca00"),  # ML-KEM NTT LE
        bytes.fromhex("000064f7ffd83102fff8150300039e44"),  # ML-DSA NTT BE
        bytes.fromhex("fb0fd01e342bc82b301bf61083181f26"),  # FN-DSA Falcon GMb LE
        bytes.fromhex("0609608648016503040314"),            # SLH-DSA-SHA2-128s OID
        b"HQC-128",
        b"Classic-McEliece-348864",
    ]))
    bom_all = cbomscan.scan(str(p_all))
    fams = {cbomscan._prop(c, "cbomscan:family") for c in bom_all["components"] if c["type"] == "cryptographic-asset"}
    assert fams == {"ML-KEM", "ML-DSA", "FN-DSA", "SLH-DSA", "HQC", "Classic-McEliece"}
    assert cbomscan._prop(bom_all["metadata"], "cbomscan:pqc-posture") == "pqc-only"
    assert cbomscan._prop(bom_all["metadata"], "cbomscan:pqc-diversity") == "multi-family"

    # 2. Symbol detection across liboqs/PQClean/OpenSSL/wolfSSL/BoringSSL without OQS cross-contamination
    for sym, want in [
        ("OQS_KEM_classic_mceliece_348864_new", "Classic-McEliece"),
        ("OQS_KEM_hqc_128_new", "HQC"),
        ("OQS_SIG_falcon_512_new", "FN-DSA"),
        ("OQS_SIG_sphincs_sha2_128f_simple_new", "SLH-DSA"),
        ("ossl_ml_kem_encap", "ML-KEM"),
        ("wc_MlKemKey_Encapsulate", "ML-KEM"),
        ("BCM_mlkem768_encap", "ML-KEM"),
        ("ossl_ml_dsa_sign", "ML-DSA"),
        ("ossl_slh_dsa_sign", "SLH-DSA"),
    ]:
        out_s = []
        cbomscan._match_sym(sym, 0, "defined", set(), out_s)
        assert out_s and out_s[0][0] == want, (sym, out_s)

    # 3. False-positive resistance on generic strings and symbols
    p_fp = tmp_path / "generic.bin"
    p_fp.write_bytes(b"Millennium Falcon board rev 2\x00hqc\x00hqc_counter\x00sphinx_doc\x00")
    bom_fp = cbomscan.scan(str(p_fp))
    assert [c for c in bom_fp["components"] if c["type"] == "cryptographic-asset"] == []
    assert cbomscan._prop(bom_fp["metadata"], "cbomscan:pqc-posture") == "none"
    for neg_sym in ("falcon_board_init", "get_hqc_status", "OQS_KEM_new", "OQS_SIG_new"):
        out_s = []
        cbomscan._match_sym(neg_sym, 0, "defined", set(), out_s)
        assert out_s == [], (neg_sym, out_s)

    # 4. End-to-end scan-image posture reporting: quantum-vulnerable vs pqc-only vs hybrid-pqc
    fw = tmp_path / "fw_pqc"
    fw.mkdir()
    (fw / "a_classic.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + bytes.fromhex("06092a864886f70d010101"))
    (fw / "b_pqconly.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + bytes.fromhex("0609608648016503040402"))
    (fw / "c_hybrid.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + b"X25519MLKEM768\x00")
    out_img = tmp_path / "out_pqc"
    key = tmp_path / "k.pem"
    assert run("scan-image", str(fw), "-o", str(out_img), "--key", str(key)).returncode == 0
    rows = {r["file"]: r for r in csv.DictReader((out_img / "summary.csv").open())}
    assert rows["a_classic.elf"]["pqc_posture"] == "quantum-vulnerable" and rows["a_classic.elf"]["hybrid_ready"] == "false"
    assert rows["b_pqconly.elf"]["pqc_posture"] == "pqc-only" and rows["b_pqconly.elf"]["hybrid_ready"] == "false"
    assert rows["c_hybrid.elf"]["pqc_posture"] == "hybrid-pqc" and rows["c_hybrid.elf"]["hybrid_ready"] == "true"
    md = (out_img / "summary.md").read_text()
    assert "PQC posture counts (files):" in md and "| PQC-Posture |" in md

    # 5. Exhaustive CycloneDX 1.6 enum check across all rule tables
    valid_proto = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other"}
    all_rules = (
        [(n, fam, prim) for n, fam, prim, *_ in cbomscan.SIGS]
        + [(n, fam, prim) for n, fam, prim, *_ in cbomscan.STRS]
        + [(n, fam, prim) for _, n, fam, prim, _ in cbomscan.SYMRULES]
        + [(n, fam, prim) for _, n, fam, prim, _ in cbomscan.NEEDED_RULES]
    )
    for name, fam, prim in all_rules:
        cp = cbomscan._build_crypto_properties(name, fam, prim)
        if cp["assetType"] == "algorithm":
            assert cp["algorithmProperties"]["primitive"] in cbomscan.CDX16_PRIMITIVES, (name, cp)
        elif cp["assetType"] == "protocol":
            assert cp["protocolProperties"]["type"] in valid_proto, (name, cp)


def test_cli_entrypoint_and_version_sync():
    assert cbomscan.VERSION == "1.1.0"
    pyproject = open(os.path.join(HERE, "pyproject.toml")).read()
    assert f'version = "{cbomscan.VERSION}"' in pyproject

    with pytest.raises(SystemExit) as exc:
        cbomscan.main(["--version"])
    assert exc.value.code == 0

    cli_bin = os.path.join(os.path.dirname(sys.executable), "cbomscan")
    if os.path.exists(cli_bin):
        r = subprocess.run([cli_bin, "--version"], capture_output=True, text=True)
        assert r.returncode == 0 and f"cbomscan {cbomscan.VERSION}" in r.stdout


def test_policy_gate_fail_on_scan_and_image(tmp_path):
    key = tmp_path / "k.pem"

    # 1. RSA binary (quantum-vulnerable, non-hybrid, not deprecated)
    f_rsa = tmp_path / "rsa.bin"
    f_rsa.write_bytes(b"\x00" * 16 + bytes.fromhex("06092a864886f70d010101"))
    o_rsa = tmp_path / "rsa.cbom.json"
    assert run("scan", str(f_rsa), "-o", str(o_rsa), "--key", str(key), "--fail-on", "none").returncode == 0
    assert run("scan", str(f_rsa), "-o", str(o_rsa), "--key", str(key), "--fail-on", "deprecated").returncode == 0

    o_qv = tmp_path / "rsa_qv.cbom.json"
    r_qv = run("scan", str(f_rsa), "-o", str(o_qv), "--key", str(key), "--fail-on", "quantum-vulnerable")
    assert r_qv.returncode == 2 and "POLICY FAIL (quantum-vulnerable)" in r_qv.stderr
    assert o_qv.exists() and (tmp_path / "rsa_qv.cbom.json.sig").exists()
    assert run("verify", str(o_qv), "--target", str(f_rsa)).returncode == 0

    # 2. MD5-only binary (deprecated, symmetric-or-hash-only -> passes non-hybrid)
    f_md5 = tmp_path / "md5.bin"
    f_md5.write_bytes(b"\x00" * 16 + bytes.fromhex("78a46ad756b7c7e8"))
    o_md5 = tmp_path / "md5.cbom.json"
    assert run("scan", str(f_md5), "-o", str(o_md5), "--key", str(key), "--fail-on", "non-hybrid").returncode == 0
    r_dep = run("scan", str(f_md5), "-o", str(o_md5), "--key", str(key), "--fail-on", "deprecated")
    assert r_dep.returncode == 2 and "POLICY FAIL (deprecated)" in r_dep.stderr
    assert run("verify", str(o_md5), "--target", str(f_md5)).returncode == 0

    # 3. Hybrid binary vs PQC-only binary on --fail-on non-hybrid
    f_hyb = tmp_path / "hyb.bin"
    f_hyb.write_bytes(b"\x00" * 16 + b"X25519MLKEM768\x00")
    assert run("scan", str(f_hyb), "-o", str(tmp_path / "hyb.json"), "--key", str(key), "--fail-on", "non-hybrid").returncode == 0

    f_pqc = tmp_path / "pqc.bin"
    f_pqc.write_bytes(b"\x00" * 16 + bytes.fromhex("0609608648016503040402"))
    assert run("scan", str(f_pqc), "-o", str(tmp_path / "pqc_qv.json"), "--key", str(key), "--fail-on", "quantum-vulnerable").returncode == 0
    r_nh = run("scan", str(f_pqc), "-o", str(tmp_path / "pqc_nh.json"), "--key", str(key), "--fail-on", "non-hybrid")
    assert r_nh.returncode == 2 and "POLICY FAIL (non-hybrid)" in r_nh.stderr

    # 4. scan-image with --fail-on writes all reports + signatures before exiting 2
    fw = tmp_path / "fw_gate"
    fw.mkdir()
    (fw / "ok_hyb.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + b"X25519MLKEM768\x00")
    (fw / "bad_rsa.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + bytes.fromhex("06092a864886f70d010101"))
    out_img = tmp_path / "out_gate"
    r_img = run("scan-image", str(fw), "-o", str(out_img), "--key", str(key), "--fail-on", "non-hybrid")
    assert r_img.returncode == 2 and "POLICY FAIL (non-hybrid)" in r_img.stderr
    assert (out_img / "summary.md").exists() and (out_img / "summary.csv").exists()
    assert (out_img / "cboms" / "bad_rsa.elf.cbom.json.sig").exists()


def test_sarif_export_scan_and_scan_image(tmp_path):
    key = tmp_path / "k.pem"

    # 1. Single scan with RSA + MD5 + --sarif + --fail-on quantum-vulnerable
    f_mix = tmp_path / "mix.bin"
    f_mix.write_bytes(b"\x00" * 16 + bytes.fromhex("06092a864886f70d010101") + b"\x00" * 16 + bytes.fromhex("78a46ad756b7c7e8"))
    out_cbom = tmp_path / "mix.cbom.json"
    out_sarif = tmp_path / "mix.sarif"
    r = run("scan", str(f_mix), "-o", str(out_cbom), "--key", str(key), "--sarif", str(out_sarif), "--fail-on", "quantum-vulnerable")
    assert r.returncode == 2
    assert out_cbom.exists() and (tmp_path / "mix.cbom.json.sig").exists() and out_sarif.exists()

    sarif = json.loads(out_sarif.read_text())
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    driver = run0["tool"]["driver"]
    assert driver["name"] == "cbomscan" and driver["version"] == cbomscan.VERSION
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert rule_ids == {"cbomscan/quantum-vulnerable", "cbomscan/deprecated-crypto", "cbomscan/non-hybrid-pqc"}

    res_by_rule = {res["ruleId"]: res for res in run0["results"]}
    assert set(res_by_rule.keys()) == rule_ids
    assert res_by_rule["cbomscan/deprecated-crypto"]["level"] == "error"
    for res in run0["results"]:
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        assert isinstance(loc["region"]["byteOffset"], int) and loc["region"]["byteOffset"] >= 0
        assert res["message"]["text"] and res["properties"]["recommendation"]

    # 2. scan-image with hybrid ELF + classic ELF -> only classic ELF gets non-hybrid-pqc
    fw = tmp_path / "fw_sarif"
    fw.mkdir()
    (fw / "hybrid.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + b"X25519MLKEM768\x00")
    (fw / "classic.elf").write_bytes(b"\x7fELF" + b"\x00" * 32 + bytes.fromhex("06092a864886f70d010101"))
    out_img = tmp_path / "out_sarif"
    img_sarif = tmp_path / "image.sarif"
    assert run("scan-image", str(fw), "-o", str(out_img), "--key", str(key), "--sarif", str(img_sarif)).returncode == 0
    img_doc = json.loads(img_sarif.read_text())
    non_hyb = [r for r in img_doc["runs"][0]["results"] if r["ruleId"] == "cbomscan/non-hybrid-pqc"]
    assert len(non_hyb) == 1 and non_hyb[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "classic.elf"
