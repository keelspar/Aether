#!/usr/bin/env python3
"""
Build an offline Sentinel AV signature pack (see src/pack.rs).

Usage:
  python3 tools/make_pack.py [source_home] [output.zip]

  source_home  directory containing signatures.db + dns_blocklist.txt
               (default: ~/.sentinel-av — run `sentinel-av update` first)
  output.zip   destination pack path (default: ./sentinel-pack.zip)

The pack is signed with the maintainer Ed25519 key (tools/sign_release.py,
key in release-keys/signing_key.hex or $SENTINEL_SIGNING_KEY). Copy it to
the air-gapped machine on USB and run:

  sentinel-av update --offline sentinel-pack.zip
"""
import datetime
import hashlib
import json
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sign_release as sr  # noqa: E402


def main():
    home = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.sentinel-av")
    out = sys.argv[2] if len(sys.argv) > 2 else "sentinel-pack.zip"
    here = os.path.dirname(os.path.abspath(__file__))
    keyfile = os.environ.get(
        "SENTINEL_SIGNING_KEY", os.path.join(here, "..", "release-keys", "signing_key.hex")
    )

    db_path = os.path.join(home, "signatures.db")
    dns_path = os.path.join(home, "dns_blocklist.txt")
    db = open(db_path, "rb").read()
    dns = open(dns_path, "rb").read()

    sigs = sum(
        1
        for line in db.decode("utf-8", "replace").splitlines()
        if line[:2] in ("H|", "M|", "1|", "S|", "P|")
    )
    manifest = {
        "version": "2.1.0",
        "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "db_sha256": hashlib.sha256(db).hexdigest(),
        "dns_sha256": hashlib.sha256(dns).hexdigest(),
        "signatures": sigs,
    }
    mbytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode()

    sk = bytes.fromhex(open(keyfile).read().strip())
    pk = sr.publickey(sk)
    sig = sr.signature(mbytes, sk, pk)

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("signatures.db", db)
        z.writestr("dns_blocklist.txt", dns)
        z.writestr("manifest.json", mbytes)
        z.writestr("manifest.json.sig", sig.hex() + "\n")

    print(f"pack written: {out} ({os.path.getsize(out)} bytes, {sigs} signatures, signed)")


if __name__ == "__main__":
    main()
