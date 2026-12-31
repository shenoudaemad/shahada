# changelog

## 1.0.0 — 2026-12-31

First release.

- `verify`, `info`, `certs`, `scan`, all with `--json`.
- Authenticode file digest for sha1/sha256/sha384/sha512, computed over the headers with the checksum and the certificate-table entry skipped, the sections in file order, and the tail before the certificate table.
- DER reader and PKCS#7 SignedData walk: digest algorithm and embedded digest, signer certificate matched by serial, issuer, validity window, chain contents, signing time and RFC 3161 timestamp presence.
- `verify.py`: 31/31 signed files match their signature, 31/31 certificate CN sets identical to OpenSSL, 31/31 digest bytes found by `openssl asn1parse`, a one-byte flip caught, an unsigned copy reported as unsigned.
