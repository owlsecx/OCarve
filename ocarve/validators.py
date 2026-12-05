from __future__ import annotations

import struct
import zlib
from typing import Optional

def validate_carved(chunk: bytes, cat: str, name: str) -> bool:
    if len(chunk) < 16:
        return False
    try:
        if name == "JPEG":
            return chunk.count(b'\x00') < len(chunk) * 0.9 and chunk[:2] == b'\xff\xd8'
        if name == "PNG":
            return len(chunk) > 24 and b'IHDR' in chunk[:32]
        if name == "PDF":
            return b'obj' in chunk[:500] or b'stream' in chunk[:500]
        if name == "DOCX/XLSX/PPTX":
            return len(chunk) > 30 and b'[Content_Types].xml' in chunk
        if name == "ZIP":
            return len(chunk) > 30
        if name == "ICO":
            cnt = struct.unpack_from('<H', chunk, 4)[0]
            return (1 <= cnt <= 64 and chunk[9] == 0 and len(chunk) >= 6 + 16 * cnt
                    and struct.unpack_from('<H', chunk, 10)[0] in (0, 1)
                    and struct.unpack_from('<H', chunk, 12)[0] in (0, 1, 4, 8, 16, 24, 32)
                    and struct.unpack_from('<I', chunk, 18)[0] == 6 + 16 * cnt)
        if name == "GZIP":
            return chunk[0]==0x1f and chunk[1]==0x8b and chunk[2]==0x08
        if name == "ELF":
            return len(chunk) > 16 and chunk[4] in (1,2) and chunk[5] in (1,2)
        if name == "PE (EXE/DLL)":
            if len(chunk) < 64: return False
            pe_off = struct.unpack_from('<I', chunk, 0x3C)[0]
            return pe_off < len(chunk) - 4 and chunk[pe_off:pe_off+2] == b'PE'
        if name == "SQLite":
            return chunk[:16] == b'SQLite format 3\x00'
        if name == "LUKS Volume":
            return chunk[:6] == b'LUKS\xba\xbe'
        if name == "GPT Header":
            return chunk[:8] == b'EFI PART'
        if name in ("WebP", "WAV", "AVI"):
            form = {"WebP": b'WEBP', "WAV": b'WAVE', "AVI": b'AVI '}[name]
            return chunk[8:12] == form
        if name == "BMP":
            fsz = struct.unpack_from('<I', chunk, 2)[0]
            return chunk[6:10] == b'\x00'*4 and 26 <= fsz and \
                   struct.unpack_from('<I', chunk, 14)[0] in (12, 40, 52, 56, 64, 108, 124)
        if name == "Java CLASS":
            return 45 <= struct.unpack_from('>H', chunk, 6)[0] <= 80
        if name == "Mach-O FAT":
            return 1 <= struct.unpack_from('>I', chunk, 4)[0] <= 20
        if name in ("DER Certificate", "PKCS#12"):
            return chunk[4:6] == b'\x30\x82' if name == "DER Certificate" else chunk[4:5] == b'\x02'
    except Exception:
        return False
    return True


NON_CARVABLE = {"MBR", "EXT Superblock"}


ZIP_NAMES = ("ZIP", "DOCX/XLSX/PPTX")


def derive_size(data, idx: int, name: str, max_size: int) -> Optional[int]:
    """Exact object length from the format's own length fields (None = unknown)."""
    try:
        avail = len(data) - idx
        if name in ("WebP", "WAV", "AVI"):
            n = struct.unpack_from('<I', data, idx + 4)[0] + 8
        elif name == "BMP":
            n = struct.unpack_from('<I', data, idx + 2)[0]
        elif name == "ICO":
            cnt = struct.unpack_from('<H', data, idx + 4)[0]
            if not 1 <= cnt <= 64:
                return None
            n = max(sum(struct.unpack_from('<II', data, idx + 6 + 16 * k + 8))
                    for k in range(cnt))
        elif name in ("DER Certificate", "PKCS#12"):
            n = struct.unpack_from('>H', data, idx + 2)[0] + 4
        elif name == "GZIP":
            # Decompress to find the true end of the member (integrity check).
            d = zlib.decompressobj(31)
            pos, end, step = idx, idx + min(max_size, avail), 1 << 20
            while pos < end and not d.eof:
                d.decompress(bytes(data[pos:min(pos + step, end)]), 1 << 16)
                while d.unconsumed_tail and not d.eof:
                    d.decompress(d.unconsumed_tail, 1 << 16)
                pos += step
            if not d.eof:
                return None
            n = min(pos, end) - idx - len(d.unused_data)
        else:
            return None
        return n if 16 <= n <= min(max_size, avail) else None
    except (struct.error, zlib.error, ValueError):
        return None


def zip_eocd_extra(data, eocd_idx: int) -> int:
    """Bytes after the 'PK\\x05\\x06' magic that still belong to the EOCD record."""
    try:
        clen = struct.unpack_from('<H', data, eocd_idx + 20)[0]
        return 18 + clen if eocd_idx + 22 + clen <= len(data) else 0
    except struct.error:
        return 0
