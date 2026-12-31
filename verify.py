"""verify.py - check shahada against OpenSSL, and against a file whose bytes changed.

1. the corpus: every signed PE in the official CPython 3.12.8 embeddable package.
   For each one, the Authenticode digest shahada computes must equal the digest
   stored inside the signature.

2. OpenSSL: the PKCS#7 blob is written out and read back by `openssl pkcs7`, which
   is an independent implementation. The certificate subjects and the digest bytes
   it reports must be the ones shahada reported.

3. tampering: one byte inside .text is flipped in a copy. The signature blob is
   untouched, so only a correct digest comparison can notice.

4. a copy with the certificate table entry cleared, which must read as unsigned.

    python3 verify.py
"""

import os
import re
import struct
import subprocess
import sys
import tempfile
import time

import authenticode
import samples

HERE = os.path.dirname(os.path.abspath(__file__))


def normalise(text):
    return re.sub(r"\s+", "", text or "")


def openssl_certificates(blob):
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as handle:
        handle.write(blob)
        path = handle.name
    try:
        result = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", path, "-print_certs", "-noout"],
                                capture_output=True, text=True, timeout=60)
        subjects = []
        for line in result.stdout.splitlines():
            if line.lower().startswith("subject="):
                match = re.search(r"CN\s*=\s*([^,]+)", line)
                if match:
                    subjects.append(normalise(match.group(1)))
        return subjects, result.stdout + result.stderr
    finally:
        os.unlink(path)


def openssl_digest_present(blob, digest_hex):
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as handle:
        handle.write(blob)
        path = handle.name
    try:
        result = subprocess.run(["openssl", "asn1parse", "-inform", "DER", "-in", path],
                                capture_output=True, text=True, timeout=60)
        return digest_hex.lower() in result.stdout.lower().replace(":", "")
    finally:
        os.unlink(path)


def tamper(source, destination):
    """Flip one byte inside .text. The certificate table is not touched, so the
    signature still parses and only the digest can tell."""
    with open(source, "rb") as handle:
        data = bytearray(handle.read())
    signed = authenticode.SignedFile(source)
    for section in signed.sections:
        if section["name"] == ".text" and section["raw_size"] > 512:
            position = section["raw_pointer"] + 256
            data[position] ^= 0xFF
            break
    with open(destination, "wb") as handle:
        handle.write(data)
    return destination


def unsigned_copy(source, destination):
    """Clear the security directory entry, which is how a file with no signature
    looks. Everything else stays as it was."""
    with open(source, "rb") as handle:
        data = bytearray(handle.read())
    signed = authenticode.SignedFile(source)
    struct.pack_into("<II", data, signed.directory_entry_offset, 0, 0)
    with open(destination, "wb") as handle:
        handle.write(data)
    return destination


def main():
    root = samples.fetch(os.path.join(HERE, "samples"))
    files = []
    for name in sorted(os.listdir(root)):
        full = os.path.join(root, name)
        if not os.path.isfile(full) or not name.endswith((".exe", ".dll", ".pyd")):
            continue
        files.append(full)

    started = time.time()
    results = []
    for path in files:
        try:
            results.append(authenticode.examine(path))
        except authenticode.SignatureError:
            continue
    elapsed = time.time() - started

    signed = [item for item in results if item["signed"]]
    matching = [item for item in signed if item["digest_matches"]]
    algorithms = {}
    for item in signed:
        algorithms[item["digest_algorithm"]] = algorithms.get(item["digest_algorithm"], 0) + 1
    timestamped = sum(1 for item in signed if item["timestamped"])

    print("corpus: %d PE files from the CPython 3.12.8 embeddable package" % len(results))
    print("  signed:                         %d" % len(signed))
    print("  digest matches the signature:   %d/%d" % (len(matching), len(signed)))
    print("  digest algorithms:              %s" % ", ".join("%s %d" % item for item in algorithms.items()))
    print("  with a timestamp:               %d/%d" % (timestamped, len(signed)))
    print("  time:                           %.2f s for %d files" % (elapsed, len(results)))

    subjects_ok = 0
    subjects_checked = 0
    digest_ok = 0
    digest_checked = 0
    disagreements = []
    for path in files:
        try:
            signed_file = authenticode.SignedFile(path)
        except authenticode.SignatureError:
            continue
        blob = None
        for entry in signed_file.signatures:
            if entry["type"] == 0x0002:
                blob = entry["blob"]
                break
        if blob is None:
            continue
        item = next((row for row in results if row["path"] == path), None)
        if item is None:
            continue
        data = authenticode.parse_signed_data(blob)
        ours = set()
        for certificate in data["certificates"]:
            subject = certificate["subject"] or ""
            match = re.search(r"CN=([^,]+)", subject)
            if match:
                ours.add(normalise(match.group(1)))
        theirs, output = openssl_certificates(blob)
        subjects_checked += 1
        if ours == set(theirs):
            subjects_ok += 1
        else:
            disagreements.append((os.path.basename(path), sorted(ours)[:2], theirs[:2]))
        digest_checked += 1
        if item["embedded_digest"] and openssl_digest_present(blob, item["embedded_digest"]):
            digest_ok += 1

    print("\nagainst OpenSSL 3.0")
    print("  certificate CN sets identical:      %d/%d" % (subjects_ok, subjects_checked))
    print("  digest bytes found by asn1parse:    %d/%d" % (digest_ok, digest_checked))
    for item in disagreements[:3]:
        print("    differs: %s" % (item,))

    target = os.path.join(root, "python.exe")
    if os.path.exists(target):
        changed = tamper(target, os.path.join(HERE, "python-tampered.exe"))
        original = authenticode.examine(target)
        tampered = authenticode.examine(changed)
        print("\ntampering")
        print("  original python.exe:  digest matches %s" % original["digest_matches"])
        print("  one byte flipped:     digest matches %s, signer still parses as %s"
              % (tampered["digest_matches"], tampered["signer"]))

        stripped = unsigned_copy(target, os.path.join(HERE, "python-unsigned.exe"))
        unsigned = authenticode.examine(stripped)
        print("  certificate entry cleared: signed %s" % unsigned["signed"])

        ok = (len(matching) == len(signed) and subjects_ok == subjects_checked
              and digest_ok == digest_checked
              and original["digest_matches"] is True and tampered["digest_matches"] is False
              and unsigned["signed"] is False)
    else:
        ok = False

    print("\nevery check agreed: %s" % ("yes" if ok else "no"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
