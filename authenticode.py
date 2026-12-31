"""authenticode.py - verify a Windows Authenticode signature with the standard library.

Two things have to be right, and they are separate:

  the hash   Authenticode does not hash the file as it sits on disk. It hashes the
             headers up to the checksum field, skips the checksum, skips the
             certificate-table entry in the data directories, hashes the rest of
             the headers, then hashes each section's raw data in order of file
             offset, then hashes whatever lies after the last section up to the
             certificate table. Get one of those steps wrong and every signed file
             in the world looks tampered with.

  the blob   the signature lives in the certificate table as a WIN_CERTIFICATE
             record holding a DER-encoded PKCS#7 SignedData. Inside it, the
             SpcIndirectDataContent carries the digest the signer computed, and
             the certificates carry the name on the signature.

This module reads both and compares them. It does not build a certificate chain
and it does not decide whether to trust the signer: it tells you what the file
says about itself and whether the bytes still match.
"""

import hashlib
import struct

OID_SHA1 = "1.3.14.3.2.26"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_RFC3161 = "1.3.6.1.4.1.311.3.3.1"
OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"
OID_SERIAL = "2.5.4.5"

DIGESTS = {
    OID_SHA1: ("sha1", 20),
    OID_SHA256: ("sha256", 32),
    OID_SHA384: ("sha384", 48),
    OID_SHA512: ("sha512", 64),
}


class SignatureError(Exception):
    pass


# ---- DER

class Node(object):
    def __init__(self, tag, value, raw):
        self.tag = tag
        self.value = value
        self.raw = raw
        self.children = []

    @property
    def constructed(self):
        return bool(self.tag & 0x20)

    def text(self):
        if self.tag == 0x0C:
            return self.value.decode("utf-8", "replace")
        if self.tag == 0x13:
            return self.value.decode("ascii", "replace")
        if self.tag == 0x16:
            return self.value.decode("ascii", "replace")
        if self.tag == 0x17:
            return self.value.decode("ascii", "replace")
        if self.tag == 0x18:
            return self.value.decode("ascii", "replace")
        if self.tag == 0x02:
            return str(int.from_bytes(self.value, "big"))
        if self.tag == 0x06:
            return decode_oid(self.value)
        return self.value.hex()


def decode_oid(raw):
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def parse_der(data, start=0, end=None):
    """Parse one TLV at start, returning (node, next offset)."""
    if end is None:
        end = len(data)
    if start + 2 > end:
        raise SignatureError("truncated DER element")
    tag = data[start]
    length = data[start + 1]
    position = start + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or position + count > end:
            raise SignatureError("unsupported DER length")
        length = int.from_bytes(data[position:position + count], "big")
        position += count
    if position + length > end:
        raise SignatureError("DER element runs past the end of its parent")
    node = Node(tag, data[position:position + length], data[start:position + length])
    if node.constructed:
        cursor = position
        while cursor < position + length:
            child, cursor = parse_der(data, cursor, position + length)
            node.children.append(child)
    return node, position + length


def parse_all(data):
    node, _next = parse_der(data, 0)
    return node


# ---- the file

class SignedFile(object):
    def __init__(self, path):
        self.path = path
        try:
            with open(path, "rb") as handle:
                self.data = handle.read()
        except (IOError, OSError) as error:
            raise SignatureError("cannot read %s: %s" % (path, error))
        self.warnings = []
        self._parse_pe()
        self.signatures = self._parse_certificates()

    def _parse_pe(self):
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise SignatureError("%s is not a PE file" % self.path)
        self.lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.lfanew:self.lfanew + 4] != b"PE\x00\x00":
            raise SignatureError("%s has no PE signature" % self.path)
        coff = self.lfanew + 4
        self.machine = struct.unpack_from("<H", data, coff)[0]
        section_count = struct.unpack_from("<H", data, coff + 2)[0]
        optional_size = struct.unpack_from("<H", data, coff + 16)[0]
        optional = coff + 20
        magic = struct.unpack_from("<H", data, optional)[0]
        self.is_64 = magic == 0x20B
        self.checksum_offset = optional + 64
        self.size_of_headers = struct.unpack_from("<I", data, optional + 60)[0]
        directory_start = optional + (112 if self.is_64 else 96)
        self.directory_entry_offset = directory_start + 4 * 8
        cert_offset, cert_size = struct.unpack_from("<II", data, self.directory_entry_offset)
        self.cert_offset = cert_offset
        self.cert_size = cert_size
        self.sections = []
        table = optional + optional_size
        for index in range(section_count):
            base = table + index * 40
            name = data[base:base + 8].rstrip(b"\x00").decode("latin-1", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, base + 8)
            self.sections.append({"name": name, "raw_size": raw_size, "raw_pointer": raw_pointer})
        self.sections.sort(key=lambda item: item["raw_pointer"])

    # ---- the Authenticode hash

    def digest(self, algorithm="sha256"):
        """The hash Authenticode signs: headers minus checksum and the certificate
        entry, then the sections in file order, then anything after the last one."""
        digest = hashlib.new(algorithm)
        data = self.data
        end_of_headers = min(self.size_of_headers, len(data))

        # 1. from the start to the checksum field
        digest.update(data[:self.checksum_offset])
        # 2. skip the checksum (4 bytes)
        position = self.checksum_offset + 4
        # 3. up to the certificate table entry in the data directories
        digest.update(data[position:self.directory_entry_offset])
        # 4. skip the 8-byte certificate table entry
        position = self.directory_entry_offset + 8
        # 5. the rest of the headers
        digest.update(data[position:end_of_headers])

        # 6. each section's raw data, in file order
        covered = end_of_headers
        for section in self.sections:
            start = section["raw_pointer"]
            length = section["raw_size"]
            if length == 0:
                continue
            digest.update(data[start:start + length])
            covered = max(covered, start + length)

        # 7. anything between the last section and the certificate table
        limit = self.cert_offset if self.cert_offset else len(data)
        if limit > covered:
            digest.update(data[covered:limit])
        return digest.digest()

    # ---- the certificate table

    def _parse_certificates(self):
        if not self.cert_offset or not self.cert_size:
            return []
        start = self.cert_offset
        end = min(start + self.cert_size, len(self.data))
        entries = []
        while start + 8 <= end:
            length, revision, kind = struct.unpack_from("<IHH", self.data, start)
            if length < 8:
                break
            blob = self.data[start + 8:start + length]
            entries.append({"revision": revision, "type": kind, "blob": blob, "size": length})
            start += (length + 7) & ~7
        return entries


# ---- the PKCS#7

def _find(node, tag):
    for child in node.children:
        if child.tag == tag:
            return child
    return None


def _oid_of(node):
    return decode_oid(node.value) if node is not None and node.tag == 0x06 else None


def parse_signed_data(blob):
    """Pull the pieces we report out of a PKCS#7 SignedData blob."""
    root = parse_all(blob)
    if root.tag != 0x30 or len(root.children) < 2:
        raise SignatureError("the certificate table does not hold a DER SEQUENCE")
    content_info = root
    content_type = _oid_of(_find(content_info, 0x06))
    result = {
        "content_type": content_type,
        "is_signed_data": content_type == OID_SIGNED_DATA,
        "digest_algorithm": None,
        "embedded_digest": None,
        "signer": None,
        "certificates": [],
        "signing_time": None,
        "timestamped": False,
        "program_name": None,
        "signer_serial": None,
    }
    if not result["is_signed_data"]:
        return result

    explicit = _find(content_info, 0xA0)
    if explicit is None or not explicit.children:
        raise SignatureError("SignedData is missing its explicit content")
    signed_data = explicit.children[0]
    parts = signed_data.children

    # digestAlgorithms SET (index 1) - the first AlgorithmIdentifier's OID
    if len(parts) > 1 and parts[1].children:
        algorithm = parts[1].children[0]
        result["digest_algorithm"] = _oid_of(_find(algorithm, 0x06))

    # encapContentInfo (index 2): OID + [0] holding SpcIndirectDataContent, which is
    # SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo }
    if len(parts) > 2:
        encap = parts[2]
        inner = _find(encap, 0xA0)
        if inner is not None and inner.children:
            indirect = inner.children[0]
            for child in indirect.children:
                if child.tag != 0x30:
                    continue
                algorithm_node = _find(child, 0x30)
                octets = _find(child, 0x04)
                if octets is not None and algorithm_node is not None:
                    result["embedded_digest"] = octets.value
                    result["digest_algorithm"] = _oid_of(_find(algorithm_node, 0x06))
                    break
            for child in indirect.children:
                text = _deepest_text(child)
                if text and not result["program_name"]:
                    result["program_name"] = text

    # certificates [0] (index 3) - each a DER SEQUENCE, we keep the subjects
    for part in parts:
        if part.tag == 0xA0:
            for certificate in part.children:
                if certificate.tag == 0x30:
                    result["certificates"].append(describe_certificate(certificate))

    # signerInfos SET: the signer's certificate is named by issuer + serial, and the
    # signed attributes carry the signing time; a timestamp arrives as an unsigned one
    for part in parts:
        if part.tag != 0x31:
            continue
        for signer in part.children:
            serial = None
            for child in signer.children:
                if child.tag == 0x30 and child.children:
                    inner = child.children[-1]
                    if inner.tag == 0x02:
                        serial = inner.text()
            if serial:
                result["signer_serial"] = serial
            for attribute_set in signer.children:
                if attribute_set.tag not in (0xA0, 0xA1):
                    continue
                for attribute in attribute_set.children:
                    oid = _oid_of(_find(attribute, 0x06))
                    if oid == OID_SIGNING_TIME:
                        values = _find(attribute, 0x31)
                        if values is not None and values.children:
                            result["signing_time"] = values.children[0].text()
                    elif oid in (OID_RFC3161, "1.2.840.113549.1.9.16.2.14"):
                        result["timestamped"] = True
    return result


def _deepest_text(node):
    """The first UTF-8 string in a subtree, used for the program name in
    SpcPeImageData. It is a display string the signer chose, not a path."""
    for child in node.children:
        if child.tag == 0x0C:
            return child.value.decode("utf-8", "replace").rstrip("\x00")
        found = _deepest_text(child)
        if found:
            return found
    return None


def _is_name(node):
    return node.tag == 0x30 and node.children and all(child.tag == 0x31 for child in node.children)


def _is_validity(node):
    return (node.tag == 0x30 and len(node.children) == 2
            and all(child.tag in (0x17, 0x18) for child in node.children))


def describe_certificate(node):
    """Read the subject, issuer, serial and validity out of an X.509 certificate.

    The fields are found by shape rather than by position: a Name is a SEQUENCE of
    SETs, a Validity is a SEQUENCE of two times, and the serial is the first INTEGER.
    That keeps the reader working when a certificate omits the optional version.
    """
    info = {"subject": None, "issuer": None, "serial": None, "not_before": None, "not_after": None}
    if not node.children:
        return info
    tbs = node.children[0]
    for child in tbs.children:
        if child.tag == 0x02 and info["serial"] is None:
            info["serial"] = child.text()
    names = [child for child in tbs.children if _is_name(child)]
    validities = [child for child in tbs.children if _is_validity(child)]
    if len(names) >= 1:
        info["issuer"] = describe_name(names[0])
    if len(names) >= 2:
        info["subject"] = describe_name(names[1])
    if validities:
        info["not_before"] = validities[0].children[0].text()
        info["not_after"] = validities[0].children[1].text()
    return info


def describe_name(node):
    values = {}
    for set_node in node.children:
        for pair in set_node.children:
            if len(pair.children) < 2:
                continue
            oid = _oid_of(pair.children[0])
            value = pair.children[1].text()
            if oid == OID_CN:
                values.setdefault("CN", value)
            elif oid == OID_O:
                values.setdefault("O", value)
            elif oid == OID_SERIAL:
                values.setdefault("serialNumber", value)
    if not values:
        return node.value.hex()[:40]
    return ", ".join("%s=%s" % (key, value) for key, value in values.items())


# ---- the verdict

def examine(path):
    signed = SignedFile(path)
    report = {
        "path": path,
        "signed": bool(signed.signatures),
        "certificates_in_table": len(signed.signatures),
        "digest_algorithm": None,
        "embedded_digest": None,
        "computed_digest": None,
        "digest_matches": None,
        "signer": None,
        "issuer": None,
        "serial": None,
        "not_before": None,
        "not_after": None,
        "signing_time": None,
        "timestamped": False,
        "program_name": None,
        "chain_length": 0,
        "warnings": signed.warnings,
    }
    for entry in signed.signatures:
        if entry["type"] != 0x0002:
            continue
        try:
            data = parse_signed_data(entry["blob"])
        except SignatureError as error:
            report["warnings"].append(str(error))
            continue
        algorithm = DIGESTS.get(data["digest_algorithm"], (None, None))
        report["digest_algorithm"] = algorithm[0] or data["digest_algorithm"]
        report["embedded_digest"] = data["embedded_digest"].hex() if data["embedded_digest"] else None
        if algorithm[0]:
            computed = signed.digest(algorithm[0])
            report["computed_digest"] = computed.hex()
            report["digest_matches"] = bool(data["embedded_digest"]) and computed == data["embedded_digest"]
        report["program_name"] = data["program_name"]
        report["signing_time"] = data["signing_time"]
        report["timestamped"] = data["timestamped"]
        report["chain_length"] = len(data["certificates"])
        chosen = None
        for certificate in data["certificates"]:
            if data.get("signer_serial") and certificate["serial"] == data["signer_serial"]:
                chosen = certificate
                break
        if chosen is None:
            for certificate in data["certificates"]:
                if certificate["subject"] and certificate["subject"] != certificate["issuer"]:
                    chosen = certificate
                    break
        if chosen is None and data["certificates"]:
            chosen = data["certificates"][0]
        if chosen is not None:
            report["signer"] = chosen["subject"]
            report["issuer"] = chosen["issuer"]
            report["serial"] = chosen["serial"]
            report["not_before"] = chosen["not_before"]
            report["not_after"] = chosen["not_after"]
        break
    return report
