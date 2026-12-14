#!/usr/bin/env python3
"""Export Scytale Signal identity key + prekeys from Google Messages `bugle_db`
into JSON suitable for `imsg-server rcs-import --xml <prov.xml> --e2ee-json <out.json>`.

Never prints private key material to stdout. Output file is written mode 0600 on Unix.
"""
import argparse
import base64
import json
import os
import sqlite3
import sys


def parse_proto(buf: bytes):
    i = 0
    fields = []
    while i < len(buf):
        tag = 0
        sh = 0
        while True:
            b = buf[i]
            i += 1
            tag |= (b & 0x7F) << sh
            if not (b & 0x80):
                break
            sh += 7
        fn = tag >> 3
        wt = tag & 7
        if wt == 0:
            v = 0
            sh = 0
            while True:
                b = buf[i]
                i += 1
                v |= (b & 0x7F) << sh
                if not (b & 0x80):
                    break
                sh += 7
            fields.append((fn, v))
        elif wt == 1:
            fields.append((fn, buf[i : i + 8]))
            i += 8
        elif wt == 2:
            ln = 0
            sh = 0
            while True:
                b = buf[i]
                i += 1
                ln |= (b & 0x7F) << sh
                if not (b & 0x80):
                    break
                sh += 7
            fields.append((fn, buf[i : i + ln]))
            i += ln
        elif wt == 5:
            fields.append((fn, buf[i : i + 4]))
            i += 4
        else:
            break
    return fields


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def main():
    ap = argparse.ArgumentParser(description="Export Scytale E2EE keys from bugle_db")
    ap.add_argument("--bugle-db", required=True, help="Path to Google Messages bugle_db SQLite file")
    ap.add_argument("--out", required=True, help="Output JSON path (mode 0600)")
    ap.add_argument("--phone", default=None, help="Optional E.164 phone sub_key to select")
    args = ap.parse_args()

    conn = sqlite3.connect(f"file:{args.bugle_db}?mode=ro", uri=True)
    if args.phone:
        row = conn.execute(
            "SELECT sub_key, data FROM settings WHERE key='2' AND sub_key=?", (args.phone,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT sub_key, data FROM settings WHERE key='2' ORDER BY last_modified_timestamp DESC LIMIT 1"
        ).fetchone()
    if not row or not row[1]:
        sys.exit("ERROR: No Tachyon identity row (key='2') found in bugle_db settings table")

    sub_key, blob = row
    fmap = {fn: val for fn, val in parse_proto(blob)}
    reg_id = fmap.get(1, b"").decode("utf-8", "ignore") if isinstance(fmap.get(1), bytes) else ""
    id_pub33 = fmap.get(4)
    id_priv32 = fmap.get(5)
    if not (isinstance(id_pub33, bytes) and len(id_pub33) == 33 and isinstance(id_priv32, bytes) and len(id_priv32) == 32):
        sys.exit("ERROR: settings key='2' row did not contain valid 33B pubkey (f4) + 32B privkey (f5)")

    pub_hex = id_pub33.hex()
    tbl = f"scytale_{pub_hex}_prekeys"
    exists = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone()
    if not exists:
        sys.exit(f"ERROR: Scytale prekeys table {tbl} not found in bugle_db")

    signed_prekey = None
    one_time_prekeys = []
    for key_id, key_type, pk_blob in conn.execute(f'SELECT key_id, key_type, prekey FROM "{tbl}"'):
        if not pk_blob:
            continue
        pf = {fn: val for fn, val in parse_proto(pk_blob)}
        pub = pf.get(2)
        priv = pf.get(3)
        if not (isinstance(pub, bytes) and len(pub) == 33 and isinstance(priv, bytes) and len(priv) == 32):
            continue
        kp = {"pub33_b64": b64(pub), "priv32_b64": b64(priv)}
        if key_type == 1:
            sig = pf.get(4, b"")
            signed_prekey = {
                "key_id": int(key_id),
                "key_pair": kp,
                "signature_b64": b64(sig) if isinstance(sig, bytes) else "",
            }
        else:
            one_time_prekeys.append({"key_id": int(key_id), "key_pair": kp})

    conn.close()
    if signed_prekey is None:
        sys.exit("ERROR: No signed prekey (key_type=1) found in Scytale prekeys table")

    bundle = {
        "registration_id": reg_id,
        "identity": {"pub33_b64": b64(id_pub33), "priv32_b64": b64(id_priv32)},
        "signed_prekey": signed_prekey,
        "one_time_prekeys": one_time_prekeys,
    }
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    try:
        os.chmod(args.out, 0o600)
    except OSError:
        pass
    print(f"Exported Scytale E2EE keys for ***{sub_key[-4:]} ({len(one_time_prekeys)} OPKs + 1 SPK) -> {args.out}")


if __name__ == "__main__":
    main()
