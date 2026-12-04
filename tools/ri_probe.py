#!/usr/bin/env python3
"""
ri_probe.py — Raw TLS 1.2 ClientHello probe to test RFC 5746 (renegotiation_info /
SCSV) and RFC 7627 (extended_master_secret) negotiation directly on the wire.

Why this exists: OpenSSL 3.x s_client has no flag to suppress renegotiation_info /
SCSV, so a raw ClientHello is the only way to distinguish servers that reject
clients lacking RFC 5746 signalling.

Sends a ClientHello mirroring the 10.6.8 backport's cipher suites, curves
(P-256/P-384/P-521), and signature_algorithms, with --no-ri / --no-ems switches.
Reads ServerHello or TLS Alert, prints JSON, and closes cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
from typing import Any

# Mirror libsecurity_ssl-55002/lib/cipherSpecs.c (TLS 1.2 AES-GCM + AES-CBC + SHA1)
BACKPORT_CIPHERS = [
    0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0x009D,  # TLS_RSA_WITH_AES_256_GCM_SHA384
    0x009C,  # TLS_RSA_WITH_AES_128_GCM_SHA256
    0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0x003C,  # TLS_RSA_WITH_AES_128_CBC_SHA256
    0x003D,  # TLS_RSA_WITH_AES_256_CBC_SHA256
    0xC027,  # TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    0xC023,  # TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    0xC00A,  # TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xC009,  # TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xC013,  # TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xC014,  # TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
]

TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF
EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_EXTENDED_MASTER_SECRET = 0x0017
EXT_RENEGOTIATION_INFO = 0xFF01


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_client_hello(
    host: str,
    include_ri_scsv: bool = True,
    include_ri_ext: bool = False,
    include_ems: bool = True,
) -> bytes:
    ciphers = list(BACKPORT_CIPHERS)
    if include_ri_scsv:
        ciphers.append(TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)

    exts = bytearray()
    if host:
        hb = host.encode("idna")
        sni_entry = struct.pack("!BH", 0, len(hb)) + hb
        exts += _ext(EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry)

    # Curves: P-256 (23), P-384 (24), P-521 (25)
    curves = struct.pack("!HHH", 23, 24, 25)
    exts += _ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(curves)) + curves)

    # Uncompressed point format
    exts += _ext(EXT_EC_POINT_FORMATS, b"\x01\x00")

    # Signature algorithms matching sslHandshakeHello.c:386-391
    sig_pairs = bytes([4, 1, 5, 1, 6, 1, 4, 3, 5, 3, 2, 1])
    exts += _ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_pairs)) + sig_pairs)

    if include_ems:
        exts += _ext(EXT_EXTENDED_MASTER_SECRET, b"")

    if include_ri_ext:
        exts += _ext(EXT_RENEGOTIATION_INFO, b"\x00")

    body = bytearray()
    body += struct.pack("!H", 0x0303)  # TLS 1.2
    body += os.urandom(32)             # client_random
    body += b"\x00"                    # empty session_id
    body += struct.pack("!H", len(cipher_bytes)) + cipher_bytes
    body += b"\x01\x00"                # null compression
    body += struct.pack("!H", len(exts)) + exts

    hs = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + bytes(body)
    rec = struct.pack("!BHH", 22, 0x0301, len(hs)) + hs
    return rec


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        data = sock.recv(n - len(chunks))
        if not data:
            raise EOFError("unexpected EOF")
        chunks += data
    return bytes(chunks)


def probe_host(
    host: str,
    port: int = 443,
    timeout: float = 8.0,
    include_ri_scsv: bool = True,
    include_ri_ext: bool = False,
    include_ems: bool = True,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "host": host,
        "port": port,
        "sent_scsv": include_ri_scsv,
        "sent_ri_ext": include_ri_ext,
        "sent_ems": include_ems,
        "ok": False,
    }
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        out["error"] = f"connect:{e}"
        return out

    try:
        sock.settimeout(timeout)
        sock.sendall(
            build_client_hello(
                host,
                include_ri_scsv=include_ri_scsv,
                include_ri_ext=include_ri_ext,
                include_ems=include_ems,
            )
        )
        hdr = _recv_exact(sock, 5)
        rec_type, rec_ver, rec_len = struct.unpack("!BHH", hdr)
        payload = _recv_exact(sock, rec_len)
        out["record_type"] = rec_type
        out["record_version"] = f"0x{rec_ver:04X}"

        if rec_type == 21:  # Alert
            if len(payload) >= 2:
                out["alert_level"] = payload[0]
                out["alert_desc"] = payload[1]
            out["error"] = f"alert:{out.get('alert_desc', -1)}"
            return out

        if rec_type != 22 or len(payload) < 4:
            out["error"] = f"unexpected_record_type:{rec_type}"
            return out

        hs_type = payload[0]
        hs_len = int.from_bytes(payload[1:4], "big")
        if hs_type != 2:  # ServerHello
            out["error"] = f"unexpected_hs_type:{hs_type}"
            return out

        # Accumulate handshake fragments if ServerHello spans multiple records
        hs_buf = bytearray(payload[4:])
        while len(hs_buf) < hs_len:
            hdr2 = _recv_exact(sock, 5)
            rt2, _, rl2 = struct.unpack("!BHH", hdr2)
            p2 = _recv_exact(sock, rl2)
            if rt2 != 22:
                out["error"] = f"mid_hs_record_type:{rt2}"
                return out
            hs_buf += p2

        sh = bytes(hs_buf[:hs_len])
        if len(sh) < 38:
            out["error"] = "short_server_hello"
            return out

        srv_ver = struct.unpack("!H", sh[0:2])[0]
        sid_len = sh[34]
        off = 35 + sid_len
        if len(sh) < off + 3:
            out["error"] = "truncated_server_hello"
            return out

        cipher = struct.unpack("!H", sh[off : off + 2])[0]
        comp = sh[off + 2]
        off += 3

        exts: list[int] = []
        ems_echoed = False
        ri_echoed = False
        ri_len: int | None = None
        if off < len(sh):
            if off + 2 > len(sh):
                out["error"] = "truncated_extension_length"
                return out
            ext_total = struct.unpack("!H", sh[off : off + 2])[0]
            off += 2
            end = off + ext_total
            if end != len(sh):
                out["error"] = "invalid_extension_vector_length"
                return out
            while off < end:
                if off + 4 > end:
                    out["error"] = "truncated_extension"
                    return out
                et, el = struct.unpack("!HH", sh[off : off + 4])
                off += 4
                if off + el > end:
                    out["error"] = "invalid_extension_length"
                    return out
                off += el
                exts.append(et)
                if et == EXT_EXTENDED_MASTER_SECRET and el == 0:
                    ems_echoed = True
                elif et == EXT_RENEGOTIATION_INFO:
                    ri_echoed = True
                    ri_len = el

        out.update(
            {
                "ok": True,
                "server_version": f"0x{srv_ver:04X}",
                "cipher": f"0x{cipher:04X}",
                "compression": comp,
                "extensions": [f"0x{e:04X}" for e in exts],
                "ems_echoed": ems_echoed,
                "ri_echoed": ri_echoed,
                "ri_ext_len": ri_len,
            }
        )
        return out
    except (OSError, EOFError, UnicodeError) as e:
        out["error"] = f"io:{e}"
        return out
    finally:
        sock.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Raw TLS 1.2 ServerHello extension probe")
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--no-ri", action="store_true", help="Omit RFC 5746 SCSV")
    ap.add_argument("--ri-ext", action="store_true", help="Send empty 0xFF01 ext instead of SCSV")
    ap.add_argument("--no-ems", action="store_true", help="Omit RFC 7627 EMS extension")
    args = ap.parse_args()

    res = probe_host(
        args.host,
        port=args.port,
        timeout=args.timeout,
        include_ri_scsv=(not args.no_ri and not args.ri_ext),
        include_ri_ext=args.ri_ext,
        include_ems=(not args.no_ems),
    )
    print(json.dumps(res))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
