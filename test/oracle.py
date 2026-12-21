#!/usr/bin/env python3
"""End-to-end oracle for the binaric-x509 library.

Builds a fresh temporary Binaric store, exercises the two bundles, and checks
every public root against OpenSSL and Python cryptography bit-for-bit.
The temporary store is deleted at exit.
"""

import calendar
import datetime
import os
import subprocess
import sys
import tempfile
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARIC = "binaric"


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)
    print(f"ok: {msg}")


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"command failed ({p.returncode}): {cmd}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p


def run_pure(fn, args, pure_bnr):
    """Run a pure root from the pure bundle. Returns stdout result lines."""
    p = subprocess.run(
        [BINARIC, "run", pure_bnr, "--root", fn, "--fuel", "unlimited"] + args,
        capture_output=True, text=True,
    )
    if p.returncode != 0:
        fail(f"{fn} run failed: {p.stderr}")
    return p.stdout.splitlines()


def b2arg(data: bytes) -> str:
    return "0x" + data.hex()


def parse_bytes_line(line: str) -> bytes:
    line = line.strip()
    assert line.startswith('#x"') and line.endswith('"'), line
    return bytes.fromhex(line[3:-1])


def parse_bool_line(line: str) -> bool:
    line = line.strip()
    if line == "true":
        return True
    if line == "false":
        return False
    fail(f"not a bool: {line!r}")


def parse_i64_line(line: str) -> int:
    return int(line.strip())


def epoch(dt: datetime.datetime) -> int:
    return calendar.timegm(dt.replace(tzinfo=datetime.timezone.utc).timetuple())


def build_certs():
    """Return (cases, chain) built with cryptography.

    cases: name -> (der, pem, nb_epoch, na_epoch, expected_sans_csv)
    chain: (chain_pem, leaf_der)
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def make_cert(not_before, not_after, sans, cn="leaf.example.com"):
        key = ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
        )
        if sans is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
            )
        cert = builder.sign(key, hashes.SHA384())
        return (
            cert.public_bytes(serialization.Encoding.DER),
            cert.public_bytes(serialization.Encoding.PEM),
            cert,
        )

    cases = {}
    nb = datetime.datetime(2026, 3, 1, 12, 0, 0)
    na = datetime.datetime(2049, 11, 15, 23, 59, 59)
    cases["utc_single"] = (*make_cert(nb, na, ["example.com"]), epoch(nb), epoch(na), "example.com")
    cases["utc_multi"] = (
        *make_cert(nb, na, ["example.com", "www.example.com", "*.example.com"]),
        epoch(nb), epoch(na), "example.com,www.example.com,*.example.com",
    )
    cases["utc_nosan"] = (*make_cert(nb, na, None), epoch(nb), epoch(na), "")

    nb2 = datetime.datetime(2055, 1, 2, 3, 4, 5)
    na2 = datetime.datetime(2056, 6, 7, 8, 9, 10)
    cases["gt_single"] = (
        *make_cert(nb2, na2, ["post2050.example.com"]),
        epoch(nb2), epoch(na2), "post2050.example.com",
    )

    # Multi-cert PEM chain: leaf first, then an unrelated second cert.
    leaf_der = cases["utc_single"][0]
    _d2, pem2, _c2 = make_cert(nb, na, ["chain-second.example.com"], cn="second.example.com")
    chain_pem = cases["utc_single"][1] + b"\n" + pem2

    return cases, (chain_pem, leaf_der)


def main():
    tmp = tempfile.mkdtemp(prefix="binaric-x509-oracle-")
    try:
        store = os.path.join(tmp, ".binaric")

        # 1. Build the library + test wrapper into a temp store.
        run([BINARIC, "project", "import-dir", os.path.join(ROOT, "lib"), "--store", store])
        run([BINARIC, "project", "import-dir", os.path.join(ROOT, "test"), "--store", store])

        # 2. Export a pure bundle (6 roots) and the crypto test wrapper.
        pure_bnr = os.path.join(tmp, "pure.bnr")
        run([
            BINARIC, "store", "export",
            "x509_csr_tbs_p384", "x509_csr_assemble_p384", "x509_cert_validity",
            "x509_cert_san_dns", "x509_pem_first_cert", "x509_needs_renewal",
            "-o", pure_bnr, "--store", store,
        ])
        wrapper_bnr = os.path.join(tmp, "csr_wrapper.bnr")
        run([BINARIC, "store", "export", "csr_wrapper", "-o", wrapper_bnr, "--store", store])

        # 3. CSR creation via x509_csr_create_p384 (single, multi, empty CN).
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        csr_cases = [
            ("single", "example.com", "example.com"),
            ("multi", "example.com", "example.com,www.example.com,*.example.com"),
            ("empty_cn", "", "san-only.example.com,www.san-only.example.com"),
        ]
        for label, cn, csv in csr_cases:
            p = subprocess.run(
                [BINARIC, "run", wrapper_bnr, "--root", "csr_wrapper", "--allow-crypto", "--fuel", "unlimited", cn, csv],
                capture_output=True, text=True,
            )
            if p.returncode != 0:
                fail(f"csr wrapper ({label}) failed: {p.stderr}")
            lines = p.stdout.splitlines()
            assert len(lines) == 4, lines
            pub = parse_bytes_line(lines[0])
            ok = parse_bool_line(lines[1])
            csr_der = parse_bytes_line(lines[2])
            err = parse_i64_line(lines[3])
            check(ok, f"csr ({label}) ok flag true")
            check(err == 0, f"csr ({label}) errno 0")
            check(len(pub) == 97 and pub[0] == 0x04, f"csr ({label}) pubkey SEC1 97")

            csr_file = os.path.join(tmp, f"csr_{label}.der")
            with open(csr_file, "wb") as f:
                f.write(csr_der)

            vp = subprocess.run(
                ["openssl", "req", "-inform", "DER", "-in", csr_file, "-verify", "-noout"],
                capture_output=True, text=True,
            )
            check(vp.returncode == 0, f"csr ({label}) openssl req -verify ({vp.stderr.strip()})")

            csr = x509.load_der_x509_csr(csr_der)
            check(csr.is_signature_valid, f"csr ({label}) is_signature_valid")
            try:
                san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                got_sans = san.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                got_sans = []
            expected_sans = [s.strip() for s in csv.split(",")] if csv else []
            check(got_sans == expected_sans, f"csr ({label}) SAN list {got_sans!r} == {expected_sans!r}")
            check(csr.public_key().curve.name == "secp384r1", f"csr ({label}) P-384 public key")
            if cn == "":
                check(len(csr.subject) == 0, f"csr ({label}) empty subject")
            else:
                check(csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value == cn,
                      f"csr ({label}) CN")

        # 4. Certificates for validity / SAN / PEM / renewal.
        cases, (chain_pem, leaf_der) = build_certs()

        for name, (der, pem, cert, nb, na, expected_sans) in cases.items():
            lines = run_pure("x509_cert_validity", [b2arg(der)], pure_bnr)
            assert len(lines) == 3, lines
            check(parse_bool_line(lines[0]), f"validity ({name}) ok")
            check(parse_i64_line(lines[1]) == nb, f"validity ({name}) notBefore")
            check(parse_i64_line(lines[2]) == na, f"validity ({name}) notAfter")

            lines = run_pure("x509_cert_san_dns", [b2arg(der)], pure_bnr)
            assert len(lines) == 2, lines
            check(parse_bool_line(lines[0]), f"san ({name}) ok")
            check(lines[1] == expected_sans, f"san ({name}) {lines[1]!r} == {expected_sans!r}")

            # renewal against Python's own comparison
            for now, window in [(nb - 10, 86400 * 7), (nb, 0),
                                (na - 86400, 86400 * 30), (na + 1, 0)]:
                lines = run_pure("x509_needs_renewal", [str(now), str(na), str(window)], pure_bnr)
                assert len(lines) == 1, lines
                got = parse_bool_line(lines[0])
                want = (na <= now) or ((na - now) <= window)
                check(got == want, f"renewal ({name}) now={now} window={window}: {got} == {want}")

        # 4b. PEM first-cert from a multi-cert chain.
        lines = run_pure("x509_pem_first_cert", [b2arg(chain_pem)], pure_bnr)
        assert len(lines) == 2, lines
        check(parse_bool_line(lines[0]), "pem_first_cert ok")
        check(parse_bytes_line(lines[1]) == leaf_der, "pem_first_cert leaf DER bit-for-bit")

        # 5. Malformed / rejection inputs return false cleanly (no trap).
        good_der = cases["utc_single"][0]
        truncated = good_der[:-1]
        flipped = bytearray(good_der)
        flipped[8] ^= 0xFF
        flipped = bytes(flipped)
        garbage = b"\x00\x01\x02\x03\xff\xfe"

        for name, der in [("truncated", truncated), ("flipped", flipped), ("garbage", garbage)]:
            lines = run_pure("x509_cert_validity", [b2arg(der)], pure_bnr)
            check(not parse_bool_line(lines[0]), f"validity rejects {name}")
            lines = run_pure("x509_cert_san_dns", [b2arg(der)], pure_bnr)
            check(not parse_bool_line(lines[0]), f"san rejects {name}")

        lines = run_pure("x509_pem_first_cert", [b2arg(b"hello world, no pem here")], pure_bnr)
        check(not parse_bool_line(lines[0]), "pem_first_cert rejects non-PEM")

        # 96-byte pubkey and bad SAN CSVs rejected by the TBS builder.
        lines = run_pure("x509_csr_tbs_p384", [b2arg(b"\x04" + b"\x00" * 95), "cn", "example.com"], pure_bnr)
        check(not parse_bool_line(lines[0]), "tbs rejects 96-byte pubkey")
        good_pub = b"\x04" + b"\x00" * 96
        lines = run_pure("x509_csr_tbs_p384", [b2arg(good_pub), "cn", ""], pure_bnr)
        check(not parse_bool_line(lines[0]), "tbs rejects empty SAN CSV")
        lines = run_pure("x509_csr_tbs_p384", [b2arg(good_pub), "cn", "example..com"], pure_bnr)
        check(not parse_bool_line(lines[0]), "tbs rejects empty label")
        lines = run_pure("x509_csr_tbs_p384", [b2arg(good_pub), "cn", "example.com, "], pure_bnr)
        check(not parse_bool_line(lines[0]), "tbs rejects empty trailing name")

        # x509_csr_assemble_p384 rejects a non-96-byte signature.
        tbs_lines = run_pure("x509_csr_tbs_p384", [b2arg(good_pub), "cn", "example.com"], pure_bnr)
        tbs = parse_bytes_line(tbs_lines[1])
        lines = run_pure("x509_csr_assemble_p384", [b2arg(tbs), b2arg(b"\x00" * 95)], pure_bnr)
        check(not parse_bool_line(lines[0]), "assemble rejects 95-byte sig")

        print("\nALL ORACLE TESTS PASSED")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
