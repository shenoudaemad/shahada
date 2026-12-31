# shahada — بيتحقق من توقيع Authenticode من غير ويندوز، بينافس Microsoft signtool (مقفول)

**بنافس:** Microsoft signtool (مقفول، بييجي مع Windows SDK) و Sysinternals sigcheck (مقفول). البدائل المفتوحة الموجودة established: osslsigncode، وسكربتات pefile+asn1crypto.
**بنكسب فين:** ملف Python واحد بالمكتبة الستاندرد بس — مفيش asn1crypto ولا cryptography ولا ويندوز. بيحسب هاش Authenticode الصح (بعد تخطّي الـchecksum ومدخل جدول الشهادات، وترتيب السكاشن بترتيب الملف) ويقارنه بالـdigest اللي جوه التوقيع نفسه، ويطلع المُوقِّع وسلسلته وخوارزمية الهاش وهل فيه timestamp؛ و`scan` على مجلد، وJSON للكل. وبيقول بصراحة «البايتات مش مطابقة للتوقيع» لما الهاش يختلف.
**متأخرين فين:** مفيش بناء سلسلة شهادات ومفيش حكم بالثقة (مفيش مخزن جذور، والأداة بتقول كده بصراحة)؛ مفيش تحقق من الـtimestamp أو الـcounter-signature؛ مفيش دعم لملفات الـcatalog (.cat)؛ ومفيش توقيع ولا إعادة توقيع.

Check whether a Windows binary still matches its Authenticode signature, offline, with the standard library only.

**Competes with:** Microsoft signtool (closed, ships with the Windows SDK) and Sysinternals sigcheck (closed). Established open alternatives: osslsigncode, and pefile+asn1crypto scripts.
**Ahead on:** one file, no dependencies — no asn1crypto, no cryptography, no Windows; the Authenticode digest is computed the way the format defines it (checksum skipped, the certificate-table entry skipped, sections hashed in file order, the tail after the last section hashed up to the certificate table) and compared with the digest inside the signature; signer, chain and hash algorithm reported; `scan` over a directory; JSON.
**Behind on:** no chain building and no trust decision (no root store is consulted, and the output says so); the timestamp and counter-signature are reported, never verified; `.cat` catalog files are not supported; it signs nothing.

## Run it

```bash
python3 shahada.py verify python.exe     # exit 0 match, 1 tampered, 2 unsigned
python3 shahada.py info   python.exe     # one line
python3 shahada.py certs  python.exe     # every certificate in the table
python3 shahada.py scan   ./bin --json
```

## Measured against OpenSSL

Corpus: the 31 PE files of the official CPython 3.12.8 embeddable package, every one signed by the Python Software Foundation through a Microsoft-issued certificate. `samples.py` downloads it.

| check | result |
|---|---|
| files that carry a signature | 31/31 |
| computed digest equals the digest inside the signature | 31/31 |
| digest algorithm | sha256 on all 31 |
| with an RFC 3161 timestamp | 31/31 |
| certificate CN sets identical to `openssl pkcs7 -print_certs` | 31/31 |
| digest bytes located by `openssl asn1parse` | 31/31 |
| runtime | 0.03 s for 31 files |
| one byte flipped in `.text` | digest no longer matches, signer still parses |
| certificate-table entry cleared | reported as unsigned |

The tampering row is the point of the tool: the signature blob is untouched by the flip, so a reader that only reports "signed: yes, by Python Software Foundation" would pass a modified binary. shahada compares the bytes.

**Read that honestly.** Agreement with OpenSSL covers the certificate names and the presence of the digest bytes, not the digest computation itself: OpenSSL does not implement Authenticode's file hash, so the only independent check on the hash is the signature's own digest, which is circular if the hash algorithm were wrong in the same way twice. The evidence that it is right is that 31 files from a third party, signed by their build pipeline, all match. Chain validity and trust are out of scope by design: a signature that matches proves the bytes are the ones the signer signed, not that the signer deserves trust.

## Screenshots

![verify](assets/verify.png)
`shahada verify python.exe`: signer, issuer, validity window, both digests, the verdict, and the timestamp.

![scan](assets/scan.png)
`shahada scan`: 31 signed binaries, each with its verdict, algorithm and signer.

![openssl](assets/verify-run.png)
`python3 verify.py`: the corpus numbers, the OpenSSL comparison, and the tampering case.

## Limits, written down

- No trust decision. A matching digest means the bytes are intact; it says nothing about whether the certificate chains to a root you trust, and there is no revocation check.
- The timestamp is detected, not verified, and no signing time is read from it.
- Catalog-signed files (`.cat`) are out of scope: many Windows binaries are signed that way rather than embedded.
- Only the first PKCS#7 entry in the certificate table is examined.
- The corpus is one vendor's release output, all sha256 and all timestamped. A sha1-signed binary and a dual-signed one are handled by the code but are not in these numbers.
- Read-only.

## Files

`shahada.py` the CLI · `authenticode.py` the PE hash, the DER reader and the PKCS#7 walk · `samples.py` the corpus download · `verify.py` the OpenSSL comparison and the tampering test.

MIT.
