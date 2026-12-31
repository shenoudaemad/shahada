#!/usr/bin/env python3
"""shahada - check a Windows Authenticode signature without Windows.

    shahada verify python.exe          # does the signature still cover these bytes
    shahada info   python.exe          # one line: signed, by whom, which hash
    shahada certs  python.exe          # every certificate in the table
    shahada scan   ./bin               # a table over a directory

Read-only, and offline: nothing is fetched, no chain is built, no store is
consulted. It answers "do the bytes match the signature" and "who does the
signature name", which are the two questions a triage step actually asks.
"""

import argparse
import json
import os
import sys

import authenticode


def command_verify(item, args):
    if args.json:
        print(json.dumps(item, indent=2))
    else:
        print("shahada %s" % item["path"])
        if not item["signed"]:
            print("  not signed: no certificate table")
        else:
            print("  signer       %s" % item["signer"])
            print("  issuer       %s" % item["issuer"])
            print("  valid        %s to %s" % (item["not_before"], item["not_after"]))
            print("  digest       %s" % item["digest_algorithm"])
            print("  computed     %s" % (item["computed_digest"] or "")[:32])
            print("  in signature %s" % (item["embedded_digest"] or "")[:32])
            print("  verdict      %s" % ("the bytes match the signature"
                                         if item["digest_matches"] else
                                         "THE BYTES DO NOT MATCH THE SIGNATURE"))
            print("  timestamp    %s" % ("present" if item["timestamped"] else "absent"))
            print("  chain        %d certificates in the table" % item["chain_length"])
        for warning in item["warnings"]:
            print("  warning      %s" % warning)
    if not item["signed"]:
        return 2
    return 0 if item["digest_matches"] else 1


def command_info(item, args):
    if args.json:
        print(json.dumps({key: item[key] for key in
                          ("path", "signed", "digest_algorithm", "digest_matches", "signer",
                           "timestamped", "chain_length")}, indent=2))
        return 0
    if not item["signed"]:
        print("%-46s unsigned" % os.path.basename(item["path"]))
        return 2
    print("%-46s %-6s %-8s %s" % (os.path.basename(item["path"]), item["digest_algorithm"],
                                  "valid" if item["digest_matches"] else "TAMPERED",
                                  item["signer"]))
    return 0 if item["digest_matches"] else 1


def command_certs(item, args):
    signed = authenticode.SignedFile(item["path"])
    rows = []
    for entry in signed.signatures:
        if entry["type"] != 0x0002:
            continue
        data = authenticode.parse_signed_data(entry["blob"])
        rows = data["certificates"]
        break
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for row in rows:
        print("subject  %s" % row["subject"])
        print("issuer   %s" % row["issuer"])
        print("serial   %s" % row["serial"])
        print("valid    %s to %s" % (row["not_before"], row["not_after"]))
        print("")
    print("%d certificates" % len(rows))
    return 0


def command_scan(args):
    rows = []
    for root, _directories, files in os.walk(args.path):
        for name in sorted(files):
            full = os.path.join(root, name)
            try:
                item = authenticode.examine(full)
            except authenticode.SignatureError:
                continue
            rows.append(item)
    rows.sort(key=lambda item: (not item["signed"], item["digest_matches"] is False, item["path"]))
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print("%-40s %-8s %-8s %-30s %s" % ("file", "signed", "verdict", "algorithm", "signer"))
    for item in rows:
        print("%-40s %-8s %-8s %-30s %s"
              % (os.path.relpath(item["path"], args.path)[:40],
                 "yes" if item["signed"] else "no",
                 ("-" if not item["signed"] else ("valid" if item["digest_matches"] else "TAMPERED")),
                 item["digest_algorithm"] or "-",
                 (item["signer"] or "-")[:60]))
    signed_count = sum(1 for item in rows if item["signed"])
    valid = sum(1 for item in rows if item["digest_matches"])
    print("\n%d files, %d signed, %d with a matching digest" % (len(rows), signed_count, valid))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="shahada", description="verify Authenticode signatures offline")
    sub = parser.add_subparsers(dest="command")

    verify = sub.add_parser("verify", help="compare the file's bytes to the signature")
    verify.add_argument("file")
    verify.add_argument("--json", action="store_true")

    info = sub.add_parser("info", help="one line per file")
    info.add_argument("file")
    info.add_argument("--json", action="store_true")

    certs = sub.add_parser("certs", help="every certificate in the table")
    certs.add_argument("file")
    certs.add_argument("--json", action="store_true")

    scan = sub.add_parser("scan", help="every PE file under a directory")
    scan.add_argument("path")
    scan.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    if args.command == "scan":
        return command_scan(args)
    try:
        item = authenticode.examine(args.file)
    except authenticode.SignatureError as error:
        print("shahada: %s" % error, file=sys.stderr)
        return 2
    handler = {"verify": command_verify, "info": command_info, "certs": command_certs}[args.command]
    return handler(item, args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os._exit(0)
