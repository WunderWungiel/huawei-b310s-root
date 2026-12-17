#!/usr/bin/env python3
"""Offline helpers for the reverse-engineered `diagd` UDP protocol.

Derived from static analysis of the unpacked generic EU B310s-22 image
`21.333.01.00.00` (`app/bin/diagd`), not from the live `.264` device. This
module is intentionally offline-only: it imports no networking code and
provides no sender. A live probe needs separate owner approval.
"""

from __future__ import annotations

import struct
from typing import Tuple

# From diagd's UDP init: sockaddr_in.sin_port receives host halfword 5, which
# on little-endian ARM is wire bytes 05 00 -> port 1280.
DIAGD_UDP_PORT = 1280
TELNETD_PORT = 8023

TEST_REQUEST_TYPE = 0x45
UNLOCK_REQUEST_TYPES = (0x40, 0x47)
UNLOCK_PASSWORD_OFFSET = 0x0B
UNLOCK_PASSWORD_LEN = 8
UNLOCK_REQUEST_LEN = 20

RESPONSE_LEN = 0x20
RESPONSE_STATUS_OFFSET = 0x0B

HDLC_FLAG = 0x7E
HDLC_ESCAPE = 0x7D
HDLC_ESCAPE_XOR = 0x20

PPP_FCS_POLY_REFLECTED = 0x8408
PPP_FCS_INIT = 0xFFFF
PPP_FCS_GOOD = 0xF0B8


def _make_fcs_table() -> Tuple[int, ...]:
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ PPP_FCS_POLY_REFLECTED if crc & 1 else crc >> 1
        table.append(crc & 0xFFFF)
    return tuple(table)


FCS_TABLE = _make_fcs_table()


def fcs_update(crc: int, data: bytes) -> int:
    for byte in data:
        crc = FCS_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc & 0xFFFF


def fcs16(data: bytes) -> int:
    """PPP/HDLC FCS-16 (poly 0x8408 reflected, init/xorout 0xffff)."""
    return fcs_update(PPP_FCS_INIT, data) ^ 0xFFFF


def _escape(data: bytes) -> bytes:
    out = bytearray()
    for byte in data:
        if byte in (HDLC_ESCAPE, HDLC_FLAG):
            out.extend((HDLC_ESCAPE, byte ^ HDLC_ESCAPE_XOR))
        else:
            out.append(byte)
    return bytes(out)


def _unescape(data: bytes) -> bytes:
    out = bytearray()
    it = iter(data)
    for byte in it:
        if byte == HDLC_FLAG:
            raise ValueError("unescaped HDLC flag inside frame")
        if byte == HDLC_ESCAPE:
            try:
                out.append(next(it) ^ HDLC_ESCAPE_XOR)
            except StopIteration as exc:
                raise ValueError("truncated HDLC escape") from exc
        else:
            out.append(byte)
    return bytes(out)


def encode_frame(payload: bytes) -> bytes:
    """Frame `payload` exactly like diagd's `gen_hdlc_packet`."""
    fcs = fcs16(payload)
    body = payload + struct.pack("<H", fcs)
    return bytes([HDLC_FLAG]) + _escape(body) + bytes([HDLC_FLAG])


def decode_frame(frame: bytes) -> bytes:
    """Decode one complete HDLC frame and verify its PPP FCS-16."""
    if len(frame) < 4 or frame[0] != HDLC_FLAG or frame[-1] != HDLC_FLAG:
        raise ValueError("frame must start and end with 0x7e")
    body = _unescape(frame[1:-1])
    if len(body) < 3:
        raise ValueError("frame too short")
    if fcs_update(PPP_FCS_INIT, body) != PPP_FCS_GOOD:
        raise ValueError("bad PPP FCS-16 residue")
    return body[:-2]


def build_test_request() -> bytes:
    """Build the minimal diagnostic payload for the `0x45` TEST handler."""
    return bytes((TEST_REQUEST_TYPE,))


def build_unlock_request(
    request_type: int = 0x40, subcmd: int = 0, password: str = ""
) -> bytes:
    """Build the 20-byte unlock payload consumed by `diagd_cversion_unlock`.

    Layout: byte 0 request type (0x40 or 0x47), byte 1 subcmd (only used by
    0x47: 1 triggers NV item 0x0f write), bytes 2..10 unused, byte 11..18
    eight-character datalock password, byte 19 NUL.

    Request type 0x47 with subcmd == 1 writes NV item 0x0f (telnet switch).
    Prefer 0x40 (or 0x47 with subcmd != 1) if NVRAM must stay untouched.
    """
    if request_type not in UNLOCK_REQUEST_TYPES:
        raise ValueError(f"unsupported unlock request type: 0x{request_type:02x}")
    if not 0 <= subcmd <= 0xFF:
        raise ValueError("subcmd must fit in one byte")
    try:
        pwd = password.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("password must be ASCII") from exc
    if len(pwd) != UNLOCK_PASSWORD_LEN or b"\x00" in pwd:
        raise ValueError("password must be exactly 8 non-NUL bytes")
    payload = bytes((request_type, subcmd)) + b"\x00" * 9 + pwd + b"\x00"
    assert len(payload) == UNLOCK_REQUEST_LEN
    assert payload[UNLOCK_PASSWORD_OFFSET : UNLOCK_PASSWORD_OFFSET + 8] == pwd
    return payload


def frame_unlock_request(
    request_type: int = 0x40, subcmd: int = 0, password: str = ""
) -> bytes:
    return encode_frame(build_unlock_request(request_type, subcmd, password))


def parse_unlock_response(payload: bytes) -> Tuple[int, str]:
    """Return (request_type, status) from a decoded 32-byte unlock response."""
    if len(payload) < RESPONSE_LEN:
        raise ValueError(f"unlock response too short: {len(payload)} bytes")
    request_type = payload[0]
    raw_status = payload[RESPONSE_STATUS_OFFSET:RESPONSE_LEN]
    status = raw_status.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return request_type, status
