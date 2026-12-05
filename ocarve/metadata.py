from __future__ import annotations

import re
import struct
from datetime import datetime, timezone
from typing import Dict

def extract_jpeg_exif(chunk: bytes) -> Dict:
    meta = {}
    try:
        i = 2
        while i < min(len(chunk), 65536):
            if chunk[i] != 0xFF: break
            marker = chunk[i+1]
            if marker == 0xD9: break
            if marker in (0xD8, 0xD9, 0x01):
                i += 2; continue
            if i+4 > len(chunk): break
            seg_len = struct.unpack_from('>H', chunk, i+2)[0]
            seg     = chunk[i+4:i+2+seg_len]
            if marker == 0xE1 and seg[:4] == b'Exif':
                meta["EXIF"] = f"present ({len(seg)} bytes)"
            if marker == 0xE0 and seg[:4] == b'JFIF':
                meta["format"] = "JFIF"
                if len(seg) >= 12:
                    meta["density_unit"] = seg[7]
                    meta["x_density"]    = struct.unpack_from('>H', seg, 8)[0]
                    meta["y_density"]    = struct.unpack_from('>H', seg, 10)[0]
            if marker in (0xC0, 0xC2):
                if len(seg) >= 5:
                    meta["precision"] = seg[0]
                    meta["height"]    = struct.unpack_from('>H', seg, 1)[0]
                    meta["width"]     = struct.unpack_from('>H', seg, 3)[0]
            i += 2 + seg_len
    except Exception:
        pass
    return meta


def extract_png_chunks(chunk: bytes) -> Dict:
    meta = {}
    try:
        pos = 8
        while pos + 12 <= len(chunk):
            length = struct.unpack_from('>I', chunk, pos)[0]
            ctype  = chunk[pos+4:pos+8].decode('ascii', errors='replace')
            data   = chunk[pos+8:pos+8+length]
            if ctype == 'IHDR' and len(data) >= 13:
                meta['width']      = struct.unpack_from('>I', data, 0)[0]
                meta['height']     = struct.unpack_from('>I', data, 4)[0]
                meta['bit_depth']  = data[8]
                meta['color_type'] = data[9]
            if ctype == 'tEXt':
                kv = data.split(b'\x00', 1)
                if len(kv) == 2:
                    k, v = kv
                    meta[k.decode('ascii','replace')] = v.decode('utf-8','replace')
            pos += 12 + length
    except Exception:
        pass
    return meta


def extract_pe_meta(chunk: bytes) -> Dict:
    meta = {}
    try:
        pe_off = struct.unpack_from('<I', chunk, 0x3C)[0]
        if pe_off + 24 > len(chunk): return meta
        if chunk[pe_off:pe_off+4] != b'PE\x00\x00': return meta
        machine   = struct.unpack_from('<H', chunk, pe_off+4)[0]
        num_sec   = struct.unpack_from('<H', chunk, pe_off+6)[0]
        timestamp = struct.unpack_from('<I', chunk, pe_off+8)[0]
        arch_map  = {0x14c:'i386', 0x8664:'x86-64', 0xaa64:'ARM64',
                     0x1c0:'ARM',  0x200:'IA64'}
        meta['arch']       = arch_map.get(machine, f'0x{machine:04X}')
        meta['sections']   = num_sec
        meta['timestamp']  = datetime.fromtimestamp(timestamp, timezone.utc).isoformat() if timestamp else ""
        meta['subsystem']  = ""
        try:
            opt_magic = struct.unpack_from('<H', chunk, pe_off+24)[0]
            ss_off    = pe_off + 24 + (68 if opt_magic==0x10b else 84)
            sub       = struct.unpack_from('<H', chunk, ss_off)[0]
            ss_map    = {1:'Native',2:'GUI',3:'CUI',9:'WinCE',10:'EFI'}
            meta['subsystem'] = ss_map.get(sub, str(sub))
        except Exception:
            pass
    except Exception:
        pass
    return meta


def extract_elf_meta(chunk: bytes) -> Dict:
    meta = {}
    try:
        if chunk[:4] != b'\x7fELF': return meta
        ei_class = chunk[4]   # 1=32-bit  2=64-bit
        ei_data  = chunk[5]   # 1=LE  2=BE
        e_type   = struct.unpack_from('<H' if ei_data==1 else '>H', chunk, 16)[0]
        e_machine= struct.unpack_from('<H' if ei_data==1 else '>H', chunk, 18)[0]
        e_entry  = struct.unpack_from('<I' if ei_class==1 else '<Q', chunk, 24)[0] if ei_data==1 else \
                   struct.unpack_from('>I' if ei_class==1 else '>Q', chunk, 24)[0]
        type_map    = {1:'RELOC',2:'EXEC',3:'DYN',4:'CORE'}
        machine_map = {0x3:'x86',0x28:'ARM',0x3e:'x86-64',0xb7:'AArch64',0xf3:'RISC-V',0x8:'MIPS'}
        meta['class']     = '64-bit' if ei_class==2 else '32-bit'
        meta['endian']    = 'BE' if ei_data==2 else 'LE'
        meta['type']      = type_map.get(e_type, f'0x{e_type:04X}')
        meta['arch']      = machine_map.get(e_machine, f'0x{e_machine:04X}')
        meta['entry']     = f'0x{e_entry:X}'
    except Exception:
        pass
    return meta


def extract_pdf_meta(chunk: bytes) -> Dict:
    meta = {}
    try:
        text = chunk[:8192].decode('latin-1', errors='replace')
        for key in ('Title','Author','Subject','Keywords','Creator','Producer'):
            m = re.search(rf'/{key}\s*\(([^)]{1,200})\)', text)
            if m: meta[key] = m.group(1)
        m = re.search(r'PDF-(\d+\.\d+)', text)
        if m: meta['version'] = m.group(1)
    except Exception:
        pass
    return meta


def extract_metadata(chunk: bytes, name: str) -> Dict:
    if name == "JPEG":          return extract_jpeg_exif(chunk)
    if name == "PNG":           return extract_png_chunks(chunk)
    if name == "PE (EXE/DLL)": return extract_pe_meta(chunk)
    if name == "ELF":           return extract_elf_meta(chunk)
    if name == "PDF":           return extract_pdf_meta(chunk)
    return {}
