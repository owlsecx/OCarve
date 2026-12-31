from __future__ import annotations

import struct
from typing import Any, Iterator, Tuple

from .extent import find_files
from .signatures import KINDS

# How much of the original a carved file is
COMPLETE, CUT, UNKNOWN = "complete", "cut or damaged", "end not known"

NON_CARVABLE = {"MBR", "EXT Superblock"}


def validate_carved(chunk: bytes, name: str) -> bool:
    """Checks for the signatures that have no structure to follow, and telling
    office documents from other ZIP archives."""
    try:
        if name in ("DOCX/XLSX/PPTX", "ZIP"):
            return (b"[Content_Types].xml" in chunk) == (name != "ZIP")
        if name == "MySQL FRM":
            return 5 <= chunk[2] <= 12 and chunk[4] == 1 and struct.unpack_from("<H", chunk, 6)[0] == 4096
        if name in ("FAT32 Boot", "NTFS Boot"):
            return chunk[510:512] == b"\x55\xaa"
        if name == "LUKS Volume":
            return struct.unpack_from(">H", chunk, 6)[0] in (1, 2)
        if name == "GPT Header":
            return struct.unpack_from("<I", chunk, 12)[0] in range(92, 513)
    except (struct.error, IndexError):
        return False
    return len(chunk) >= 16


def candidates(data: Any, sig: Tuple) -> Iterator[Tuple[int, int, str]]:
    """(offset, size, state) for one signature: exact where the format can be followed."""
    _cat, name, header, footer, max_size, method = sig
    if name in KINDS:
        for off, size, whole in find_files(data, header, KINDS[name], max_size):
            yield off, size, COMPLETE if whole else UNKNOWN if name == "FLAC" else CUT
        return
    pos = 0
    while True:
        off = data.find(header, pos)
        if off < 0:
            return
        pos, size, state = off + 1, min(max_size, len(data) - off), UNKNOWN
        if method == "hf" and footer:
            last = data.find(footer, off + len(header), off + max_size)
            size, state = (last + len(footer) - off, COMPLETE) if last >= 0 else (size, CUT)
        elif max_size <= 4096 and size == max_size:
            state = COMPLETE                      # a boot sector or header of fixed size
        yield off, size, state
