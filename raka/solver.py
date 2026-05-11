#!/usr/bin/env python3
"""
pcap_flag_extractor.py
======================
Otomasi ekstraksi flag dari PCAP challenge "Anomaly Traffic".

Cara pakai:
    python3 pcap_flag_extractor.py anomaly_traffic.pcap clue.txt

Atau tanpa clue (pakai protocol default INTEK-RAW):
    python3 pcap_flag_extractor.py anomaly_traffic.pcap
"""

import struct
import base64
import sys
import os
import re
from collections import defaultdict


# ─────────────────────────────────────────────
# 1. Decode clue.txt
# ─────────────────────────────────────────────

def decode_clue(clue_path: str) -> str:
    """Baca dan decode clue.txt (base64 → string protokol)."""
    if not os.path.exists(clue_path):
        print(f"[!] clue.txt tidak ditemukan di '{clue_path}', pakai default: tcp")
        return "tcp"
    with open(clue_path, "r") as f:
        raw = f.read().strip()
    try:
        decoded = base64.b64decode(raw).decode("utf-8").strip()
        print(f"[*] clue.txt  : '{raw}'")
        print(f"[*] Decoded   : '{decoded}'")
        return decoded
    except Exception as e:
        print(f"[!] Gagal decode clue: {e}")
        return "tcp"


# ─────────────────────────────────────────────
# 2. Parse PCAP (pure Python, tanpa library)
# ─────────────────────────────────────────────

def parse_pcap(path: str):
    """
    Yield (src_ip, dst_ip, proto, payload_bytes) per paket.
    Hanya mendukung Ethernet + IPv4.
    """
    with open(path, "rb") as f:
        data = f.read()

    # Global header (24 byte)
    magic = struct.unpack("<I", data[:4])[0]
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1):
        raise ValueError("Bukan file PCAP valid.")

    offset = 24
    while offset + 16 <= len(data):
        # Record header
        _, _, incl_len, _ = struct.unpack("<IIII", data[offset:offset+16])
        offset += 16
        if offset + incl_len > len(data):
            break
        pkt = data[offset:offset+incl_len]
        offset += incl_len

        # Ethernet
        if len(pkt) < 14:
            continue
        eth_type = struct.unpack(">H", pkt[12:14])[0]
        if eth_type != 0x0800:   # hanya IPv4
            continue

        ip = pkt[14:]
        if len(ip) < 20:
            continue

        proto    = ip[9]
        src_ip   = ".".join(str(b) for b in ip[12:16])
        dst_ip   = ".".join(str(b) for b in ip[16:20])
        ihl      = (ip[0] & 0x0F) * 4
        transport = ip[ihl:]

        # TCP (6) atau UDP (17)
        if proto == 6 and len(transport) >= 20:
            tcp_offset = ((transport[12] >> 4) & 0xF) * 4
            payload = transport[tcp_offset:]
        elif proto == 17 and len(transport) >= 8:
            payload = transport[8:]
        else:
            payload = b""

        yield src_ip, dst_ip, proto, payload


# ─────────────────────────────────────────────
# 3. Cari fragment flag (INTEK-RAW/1.0)
# ─────────────────────────────────────────────

CHUNK_HEADER    = b"INTEK-RAW/1.0"
CHUNK_NUM_RE    = re.compile(rb"X-FLAG-CHUNK:\s*(\d+)")
FRAGMENT_RE     = re.compile(rb"X-ENCODED-FRAGMENT:\s*([A-Za-z0-9+/=]+)")


def extract_fragments(pcap_path: str, proto_hint: str) -> dict:
    """
    Scan semua paket, kumpulkan fragment berindeks dari header INTEK-RAW.
    Kembalikan dict {chunk_number: fragment_string}.
    """
    fragments = {}
    total_pkts = 0

    for src, dst, proto, payload in parse_pcap(pcap_path):
        total_pkts += 1
        if not payload or CHUNK_HEADER not in payload:
            continue

        chunk_match    = CHUNK_NUM_RE.search(payload)
        fragment_match = FRAGMENT_RE.search(payload)

        if chunk_match and fragment_match:
            num      = int(chunk_match.group(1))
            fragment = fragment_match.group(1).decode("utf-8", errors="replace")
            fragments[num] = fragment
            print(f"[+] Ditemukan  chunk {num} ({src} → {dst}): {fragment[:40]}...")

    print(f"[*] Total paket diproses : {total_pkts}")
    return fragments


# ─────────────────────────────────────────────
# 4. Gabungkan & decode
# ─────────────────────────────────────────────

def assemble_and_decode(fragments: dict) -> str:
    """Urutkan berdasarkan nomor chunk, gabung, lalu base64-decode."""
    if not fragments:
        raise ValueError("Tidak ada fragment ditemukan!")

    sorted_keys = sorted(fragments.keys())
    print(f"\n[*] Urutan chunk ditemukan: {sorted_keys}")

    combined = "".join(fragments[k] for k in sorted_keys)
    print(f"[*] Combined base64       : {combined}")

    # Tambah padding '=' jika perlu
    padding = (4 - len(combined) % 4) % 4
    decoded = base64.b64decode(combined + "=" * padding).decode("utf-8")
    return decoded


# ─────────────────────────────────────────────
# 5. Main
# ─────────────────────────────────────────────

def main():
    # Argument parsing sederhana
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    pcap_path  = sys.argv[1]
    clue_path  = sys.argv[2] if len(sys.argv) >= 3 else "clue.txt"

    print("=" * 55)
    print("  PCAP Flag Extractor — Anomaly Traffic Challenge")
    print("=" * 55)

    if not os.path.exists(pcap_path):
        print(f"[!] File tidak ditemukan: {pcap_path}")
        sys.exit(1)

    # Step 1 – decode clue
    proto_hint = decode_clue(clue_path)
    print(f"[*] Protocol hint : {proto_hint.upper()} (fokus pencarian)\n")

    # Step 2 – cari fragment
    print("[*] Scanning PCAP untuk header INTEK-RAW/1.0 ...")
    fragments = extract_fragments(pcap_path, proto_hint)

    if not fragments:
        print("\n[!] Tidak ada fragment ditemukan. Cek apakah PCAP benar.")
        sys.exit(1)

    # Step 3 – assemble & decode
    try:
        flag = assemble_and_decode(fragments)
    except Exception as e:
        print(f"\n[!] Gagal decode: {e}")
        sys.exit(1)

    print("\n" + "=" * 55)
    print(f"  FLAG  →  {flag}")
    print("=" * 55)


if __name__ == "__main__":
    main()
