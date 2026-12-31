"""samples.py - fetch a corpus of signed Windows binaries.

The corpus is the official CPython 3.12.8 embeddable package from python.org: one
console EXE, the core DLL, the extension modules and the runtime DLLs. Every file
in it is Authenticode-signed by the Python Software Foundation through a
Microsoft-issued certificate, which makes it a real corpus rather than a set of
hand-made fixtures.
"""

import io
import os
import urllib.request
import zipfile

URL = "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip"


def fetch(destination):
    target = os.path.join(destination, "py")
    if os.path.isdir(target) and any(name.endswith(".exe") for name in os.listdir(target)):
        return target
    os.makedirs(destination, exist_ok=True)
    print("downloading %s" % URL)
    with urllib.request.urlopen(URL, timeout=180) as response:
        payload = response.read()
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        archive.extractall(target)
    print("%d bytes unpacked into %s" % (len(payload), target))
    return target


if __name__ == "__main__":
    import sys
    print(fetch(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")))
