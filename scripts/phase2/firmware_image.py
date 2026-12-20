"""Pure-Python B310s-22 Balong V7R11 firmware image parsing and rewriting."""

from __future__ import annotations

import dataclasses
import struct
from dataclasses import dataclass

HEADER_FORMAT = "<III8sII16s16s32sHI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
PARTITION_MAGIC = 0xA55AAA55
SIGNATURE_MARKER = 0xFFAAAFFA
SIGNATURE_WRAPPER_SIZE = 904  # fixed v1.3 version-info block before the signature
SIGNATURE_WRAPPER_MARKER = b"\xa0\xab\xac\xae"

EXPECTED_KEY_HASH = (
    "778a8d175e602b7b779d9e05c330b5279b0661bf2eed99a20445b366d63dd697"
)

PART_NAMES = {
    0x110000: "Fastboot",
    0x200000: "M3Boot_R11",
    0x10000: "M3Boot-ptable",
    0x90000: "Kernel_R11",
    0x220000: "VxWorks_R11",
    0x230000: "M3Image_R11",
    0x240000: "DSP_R11",
    0x250000: "Nvdload_R11",
    0x590000: "System",
    0x5A0000: "APP",
    0x5B0000: "WEBUI",
}
ALLOWED_CODES = tuple(PART_NAMES)
TARGET_CODES = frozenset({0x590000, 0x5A0000, 0x5B0000})
B310_MAX_SIZES = {
    0x590000: 100 * 1024 * 1024,
    0x5A0000: 25 * 1024 * 1024,
    0x5B0000: 48 * 1024 * 1024,
}


def _make_crc_table() -> tuple[int, ...]:
    table = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
        table.append(crc & 0xFFFF)
    return tuple(table)


_CRC_TABLE = _make_crc_table()


def crc16(data: bytes) -> int:
    """CRC-16/X-25 used by Balong headers and partition block checksums."""
    crc = 0xFFFF
    table = _CRC_TABLE
    for byte in data:
        crc = table[(byte ^ crc) & 0xFF] ^ (crc >> 8)
    return (~crc) & 0xFFFF


@dataclass(frozen=True)
class PartitionHeader:
    magic: int
    hdsize: int
    hdversion: int
    unlock: bytes
    code: int
    psize: int
    date: bytes
    time: bytes
    version: bytes
    crc: int
    blocksize: int


@dataclass(frozen=True)
class Partition:
    header: PartitionHeader
    block_crcs: tuple[int, ...]
    pimage: bytes


@dataclass(frozen=True)
class FirmwareImage:
    prefix: bytes
    partitions: list[Partition]


def _pack_header(header: PartitionHeader) -> bytes:
    return struct.pack(
        HEADER_FORMAT,
        header.magic,
        header.hdsize,
        header.hdversion,
        header.unlock,
        header.code,
        header.psize,
        header.date,
        header.time,
        header.version,
        header.crc,
        header.blocksize,
    )


def _header_crc(header: PartitionHeader) -> int:
    return crc16(_pack_header(dataclasses.replace(header, crc=0)))


def _with_header_crc(header: PartitionHeader, **changes) -> PartitionHeader:
    if changes:
        header = dataclasses.replace(header, **changes)
    return dataclasses.replace(header, crc=_header_crc(header))


def _compute_block_crcs(pimage: bytes, blocksize: int) -> tuple[int, ...]:
    if blocksize <= 0:
        raise ValueError(f"invalid partition blocksize: {blocksize}")
    if not pimage:
        return ()
    nblocks = (len(pimage) + blocksize - 1) // blocksize
    return tuple(
        crc16(pimage[i * blocksize : (i + 1) * blocksize]) for i in range(nblocks)
    )


def parse_firmware(data: bytes) -> FirmwareImage:
    magic_bytes = struct.pack("<I", PARTITION_MAGIC)
    offset = data.find(magic_bytes)
    if offset < 0:
        raise ValueError("no firmware partition header found")
    prefix = data[:offset]
    partitions: list[Partition] = []
    while offset < len(data):
        if offset + HEADER_SIZE > len(data):
            raise ValueError(f"truncated partition header at offset {offset:#x}")
        if data[offset : offset + 4] != magic_bytes:
            raise ValueError(f"unexpected data at offset {offset:#x}")
        values = struct.unpack_from(HEADER_FORMAT, data, offset)
        header = PartitionHeader(*values)
        if header.hdsize < HEADER_SIZE or (header.hdsize - HEADER_SIZE) % 2:
            raise ValueError(
                f"invalid hdsize {header.hdsize} for partition {header.code:#x}"
            )
        crc_bytes = header.hdsize - HEADER_SIZE
        body_offset = offset + header.hdsize
        end = body_offset + header.psize
        if end > len(data):
            raise ValueError(
                f"partition {header.code:#x} extends past end of image"
            )
        ncrcs = crc_bytes // 2
        if ncrcs:
            block_crcs = struct.unpack_from(f"<{ncrcs}H", data, offset + HEADER_SIZE)
        else:
            block_crcs = ()
        pimage = data[body_offset:end]
        partitions.append(Partition(header=header, block_crcs=block_crcs, pimage=pimage))
        offset = (end + 3) & ~3
        if offset > len(data):
            raise ValueError("truncated trailing alignment padding")
    return FirmwareImage(prefix=prefix, partitions=partitions)


def serialize_firmware(image: FirmwareImage) -> bytes:
    out = bytearray(image.prefix)
    for part in image.partitions:
        header = part.header
        if header.hdsize != HEADER_SIZE + 2 * len(part.block_crcs):
            raise ValueError(
                f"partition {header.code:#x}: hdsize does not match CRC block length"
            )
        if header.psize != len(part.pimage):
            raise ValueError(
                f"partition {header.code:#x}: psize does not match body length"
            )
        out.extend(_pack_header(header))
        if part.block_crcs:
            out.extend(struct.pack(f"<{len(part.block_crcs)}H", *part.block_crcs))
        out.extend(part.pimage)
        out.extend(b"\0" * ((-len(out)) % 4))
    return bytes(out)


def replace_partition(image: FirmwareImage, code: int, pimage: bytes) -> FirmwareImage:
    if code not in TARGET_CODES:
        raise ValueError(f"refusing to replace non-target partition {code:#x}")
    for index, part in enumerate(image.partitions):
        if part.header.code != code:
            continue
        block_crcs = _compute_block_crcs(pimage, part.header.blocksize)
        hdsize = HEADER_SIZE + 2 * len(block_crcs)
        new_header = _with_header_crc(
            part.header, psize=len(pimage), hdsize=hdsize
        )
        new_part = Partition(header=new_header, block_crcs=block_crcs, pimage=pimage)
        partitions = list(image.partitions)
        partitions[index] = new_part
        return FirmwareImage(prefix=image.prefix, partitions=partitions)
    raise ValueError(f"partition {code:#x} not present in image")


def set_firmware_version(image: FirmwareImage, version: str) -> FirmwareImage:
    try:
        raw = version.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("firmware version must be ASCII") from exc
    if len(raw) > 32:
        raise ValueError("firmware version exceeds 32-byte header field")
    if b"\0" in raw:
        raise ValueError("firmware version must not contain NUL bytes")
    padded = raw.ljust(32, b"\0")
    partitions = [
        dataclasses.replace(
            part, header=_with_header_crc(part.header, version=padded)
        )
        for part in image.partitions
    ]
    return FirmwareImage(prefix=image.prefix, partitions=partitions)


def signature_info(pimage: bytes) -> dict | None:
    if len(pimage) < 12:
        return None
    if struct.unpack_from("<I", pimage, len(pimage) - 4)[0] != SIGNATURE_MARKER:
        return None
    sign_length = struct.unpack_from("<I", pimage, len(pimage) - 12)[0]
    if sign_length < 38 or sign_length > len(pimage):
        raise ValueError(f"invalid signature length {sign_length}")
    sig_start = len(pimage) - sign_length
    key_hash = pimage[sig_start + 6 : sig_start + 38].hex()
    return {"sign_length": sign_length, "key_hash": key_hash}


def strip_signature_pimage(pimage: bytes) -> bytes:
    info = signature_info(pimage)
    if info is None:
        return pimage
    sign_length = info["sign_length"]
    total_length = sign_length
    wrapper_end = len(pimage) - sign_length
    if (
        wrapper_end >= len(SIGNATURE_WRAPPER_MARKER)
        and pimage[wrapper_end - len(SIGNATURE_WRAPPER_MARKER) : wrapper_end]
        == SIGNATURE_WRAPPER_MARKER
    ):
        total_length += SIGNATURE_WRAPPER_SIZE
    if total_length > len(pimage):
        raise ValueError("signature wrapper extends before start of partition")
    return pimage[:-total_length]


def _partition_name(code: int) -> str:
    return PART_NAMES.get(code, f"{code:#08x}")


def validate_image(
    image: FirmwareImage,
    version: str,
    expected_key_hash: str,
    signed: bool = True,
) -> None:
    codes = tuple(part.header.code for part in image.partitions)
    if codes != ALLOWED_CODES:
        raise ValueError(
            f"unexpected partition set: {[hex(c) for c in codes]} != "
            f"{[hex(c) for c in ALLOWED_CODES]}"
        )

    try:
        version_raw = version.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("firmware version must be ASCII") from exc
    if len(version_raw) > 32 or b"\0" in version_raw:
        raise ValueError("firmware version is not a valid 32-byte header string")
    expected_version = version_raw.ljust(32, b"\0")

    signatures = []
    for part in image.partitions:
        header = part.header
        name = _partition_name(header.code)
        if header.magic != PARTITION_MAGIC:
            raise ValueError(f"{name}: bad partition magic {header.magic:#x}")
        if header.hdsize != HEADER_SIZE + 2 * len(part.block_crcs):
            raise ValueError(f"{name}: hdsize does not match block CRC count")
        if header.psize != len(part.pimage):
            raise ValueError(f"{name}: psize does not match body length")
        if header.blocksize <= 0:
            raise ValueError(f"{name}: invalid blocksize {header.blocksize}")
        if _header_crc(header) != header.crc:
            raise ValueError(f"{name}: header CRC mismatch")
        if tuple(_compute_block_crcs(part.pimage, header.blocksize)) != tuple(
            part.block_crcs
        ):
            raise ValueError(f"{name}: block CRC mismatch")
        if header.version != expected_version:
            raise ValueError(
                f"{name}: version {header.version.rstrip(b'\0')!r} != {version!r}"
            )
        if header.code in TARGET_CODES:
            limit = B310_MAX_SIZES[header.code]
            if len(part.pimage) > limit:
                raise ValueError(
                    f"{name}: size {len(part.pimage)} exceeds limit {limit}"
                )
        info = signature_info(part.pimage)
        if info is not None:
            signatures.append((name, info))

    if signed:
        if not signatures:
            raise ValueError("image is not signed")
        if len(signatures) != 1:
            raise ValueError(
                f"expected exactly one signature, found {len(signatures)}"
            )
        name, info = signatures[0]
        if info["key_hash"].lower() != expected_key_hash.lower():
            raise ValueError(
                f"{name}: signature key hash {info['key_hash']} != "
                f"{expected_key_hash}"
            )
    elif signatures:
        raise ValueError("image unexpectedly carries a signature")
