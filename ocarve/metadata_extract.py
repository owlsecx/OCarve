from __future__ import annotations

from pathlib import Path

from .app import C, c, compute_entropy, hash_bytes, print_header, section
from .session import CarveSession
from .metadata import extract_metadata

def module_metadata(session: CarveSession):
    print_header("Metadata Extractor — JPEG EXIF / PNG / ELF / PE / PDF")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    # Detect type
    type_map = [
        (b'\xff\xd8\xff',       "JPEG"),
        (b'\x89PNG\r\n\x1a\n', "PNG"),
        (b'\x7fELF',           "ELF"),
        (b'MZ',                "PE (EXE/DLL)"),
        (b'%PDF',              "PDF"),
        (b'PK\x03\x04',        "ZIP/DOCX"),
    ]
    detected = "Unknown"
    for sig, name in type_map:
        if data[:len(sig)] == sig:
            detected = name; break

    print(c(f"\n  [*] Detected type: {detected}", C.CYAN))
    meta = extract_metadata(data[:4 * 1024 * 1024], detected)

    if not meta:
        print(c("  [!] No metadata found or unsupported type.", C.YELLOW))
    else:
        section("Extracted Metadata")
        for k, v in meta.items():
            print(f"    {c(f'{k:<22}:', C.CYAN)} {c(str(v), C.WHITE)}")

    hashes = hash_bytes(data)
    ent    = compute_entropy(data[:65536])
    section("File Hashes")
    print(f"    {c('MD5    :', C.CYAN)} {hashes['md5']}")
    print(f"    {c('SHA-1  :', C.CYAN)} {hashes['sha1']}")
    print(f"    {c('SHA-256:', C.CYAN)} {hashes['sha256']}")
    print(f"    {c('Entropy:', C.CYAN)} {ent:.4f}")

    CarveSession.export_report({
        "source": fpath, "detected_type": detected,
        "size": len(data), "entropy": round(ent, 4),
        **hashes, "metadata": meta
    }, f"ocarve_meta_{Path(fpath).stem}")
