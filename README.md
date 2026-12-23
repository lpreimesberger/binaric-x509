# binaric-x509

A narrow, reusable [Binaric](https://github.com/) RVSDG library covering only what
**ACME / Let's Encrypt** needs for `ES384` (P-384): PKCS#10 CSR creation and leaf
certificate validity / SAN extraction.

This library deliberately does **not** implement chain validation, CRL, OCSP,
NameConstraints, or a large OID table — `rustls` already handles full X.509
verification in `binaric-crypto-rt`.

## Bundles

| Target | Effects | Roots | Output |
| --- | --- | --- | --- |
| `binaric-x509-pure` | `[]` (pure) | 6 | `dist/binaric-x509-pure.bnr` |
| `binaric-x509-crypto` | `[crypto]` | 1 | `dist/binaric-x509-crypto.bnr` |

## Public API

### Pure target `binaric-x509-pure` (`[]`)

- `x509_csr_tbs_p384 : (bytes pubkey_sec1_97, str cn, str san_dns_csv) -> (bool ok, bytes tbs_der)`
  Builds the RFC 2986 `CertificationRequestInfo`: version 0, a subject carrying
  `commonName` (or an empty `SEQUENCE {}` when `cn` is empty), the P-384
  `SubjectPublicKeyInfo`, and the `[0] IMPLICIT` attributes carrying
  `extensionRequest -> subjectAltName` for each comma-separated DNS name
  (trimmed of ASCII spaces). Validates `len(pubkey_sec1_97) == 97` and
  `byte[0] == 0x04`. Rejects an empty `san_dns_csv` and invalid DNS labels
  (empty label, whitespace, non-ASCII, control bytes).

- `x509_csr_assemble_p384 : (bytes tbs_der, bytes raw_sig_96) -> (bool ok, bytes csr_der)`
  Validates `len(raw_sig_96) == 96`, converts `r||s` to the DER
  `SEQUENCE { INTEGER r, INTEGER s }`, and emits
  `CertificationRequest = SEQUENCE { tbs_der, AlgorithmIdentifier(ecdsa-with-SHA384), BIT STRING }`.

- `x509_cert_validity : (bytes cert_der) -> (bool ok, i64 not_before_epoch, i64 not_after_epoch)`
  Parses `Certificate -> TBSCertificate -> ... -> Validity`, converting RFC 5280
  `UTCTime` (with the `YY >= 50 => 1900+YY` pivot) and `GeneralizedTime` to Unix
  epoch seconds with exact Gregorian leap-year math.

- `x509_cert_san_dns : (bytes cert_der) -> (bool ok, str san_dns_csv)`
  Walks the TBS through the optional `[3] EXPLICIT` extensions, finds
  `subjectAltName` (2.5.29.17), and returns every `[2]` (`0x82`) DNS name joined
  with `,`. Returns `(true, "")` when no SAN extension is present.

- `x509_pem_first_cert : (bytes chain_pem) -> (bool ok, bytes leaf_der)`
  Decodes the first `CERTIFICATE` PEM block into DER bytes (base64 decoding is
  vendored — there is no base64 primop).

- `x509_needs_renewal : (i64 now_epoch, i64 not_after_epoch, i64 renew_window_sec) -> (bool should_renew)`
  Returns `true` iff `not_after_epoch <= now_epoch` **or**
  `not_after_epoch - now_epoch <= renew_window_sec`. The subtraction is wrapping
  `i64` and is only trusted when `not_after_epoch > now_epoch` (where it cannot
  overflow), so the comparison is safe against subtraction overflow. A negative
  `renew_window_sec` is **not** special-cased: it makes the window branch true
  only when the certificate is already expired.

### Crypto target `binaric-x509-crypto` (`[crypto]`)

- `x509_csr_create_p384 : ((cap key:ecdsa_p384), bytes pubkey_sec1_97, str cn, str san_dns_csv) -> ((cap key:ecdsa_p384), bool ok, bytes csr_der, i64 err)`
  Calls `x509_csr_tbs_p384`, signs `tbs_der` with `sign_ecdsa_p384` (raw 96-byte
  `r||s`), and calls `x509_csr_assemble_p384`. The private key stays completely
  sealed inside the host / TPM.

## OIDs (exactly 7)

| Name | OID | DER |
| --- | --- | --- |
| `id-ecPublicKey` | 1.2.840.10045.2.1 | `06 07 2a 86 48 ce 3d 02 01` |
| `secp384r1` | 1.3.132.0.34 | `06 05 2b 81 04 00 22` |
| `ecdsa-with-SHA384` | 1.2.840.10045.4.3.3 | `06 08 2a 86 48 ce 3d 04 03 03` |
| `commonName` | 2.5.4.3 | `06 03 55 04 03` |
| `extensionRequest` | 1.2.840.113549.1.9.14 | `06 09 2a 86 48 86 f7 0d 01 09 0e` |
| `subjectAltName` | 2.5.29.17 | `06 03 55 1d 11` |
| DNS SAN context tag `[2]` | — | `0x82` |

## Published packages

The library ships as two signed packages in one catalog published at
<https://lpreimesberger.github.io/binaric-x509>. Trust keys are committed in
[`keys/`](keys/).

| package | effects | bundle id |
| --- | --- | --- |
| `binaric-x509-pure` | none (pure) | `92db1b94433126452fc4bba6aba25ecaa7db76231db300f732bb31ed51fb8f41` |
| `binaric-x509-crypto` | `crypto` | `3533e18e2f3039c2a0650119dd1a47b77c940b75c6f9021e2a43942baa0d6a97` |

`binaric-x509-pure` is at `seq` 2 and `binaric-x509-crypto` at `seq` 1, license `MIT`, author fingerprint
`d330227ca04ca3303d74d0ba31b67f207725f0b8c671b6077db85fb6a218e023`.

```sh
binaric pkg search --index https://lpreimesberger.github.io/binaric-x509 \
  --trust keys/catalog.bpub.json
```

## Build, test, verify

```bash
binaric project import-dir lib
binaric project check --strict
binaric project test
binaric project build --all
binaric bundle inspect dist/binaric-x509-pure.bnr
binaric bundle inspect dist/binaric-x509-crypto.bnr
python3 test/oracle.py   # end-to-end vs OpenSSL + cryptography (temp store deleted at exit)
```

## License

MIT. See [LICENSE](LICENSE).
