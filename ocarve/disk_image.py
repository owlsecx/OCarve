from __future__ import annotations

import struct

from .app import C, ProgressBar, SCAN_HIT_CAP, c, compute_entropy, contains, find_all, human_size, print_header, section
from .session import CarveSession
from .signatures import CAT_COLORS

def module_disk_image(session: CarveSession):
    print_header("Disk Image Analyzer — MBR / GPT / FAT / NTFS / EXT")
    path = input(c("\n[»] Disk image path (.img / .dd / .raw): ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    size = len(data)
    print(); print(c("─"*62, C.CYAN))
    disk_info = {"source": fpath, "size": size, "size_human": human_size(size)}

    # ── MBR ───────────────────────────────────────────────────────────────────
    boot_fs = size >= 512 and (data[54:57] == b'FAT' or data[82:85] == b'FAT' or data[3:7] in (b'NTFS', b'EXFA'))
    if size >= 512 and data[510:512] == b'\x55\xaa' and not boot_fs:
        section("Master Boot Record (MBR) Found")
        print(c("    [✔] MBR signature 0x55AA at offset 0x1FE", C.GREEN))
        partitions = []
        section("Partition Table (MBR)")
        print(f"  {'#':<4} {'STATUS':<12} {'TYPE':<14} {'START LBA':<14} {'SECTORS':<14} {'SIZE'}")
        print(c("  " + "─"*58, C.DIM))
        for i in range(4):
            eo  = 0x1BE + i*16
            if eo+16 > size: break
            e   = bytes(data[eo:eo+16])
            status  = e[0]; ptype = e[4]
            start   = struct.unpack_from('<I', e, 8)[0]
            sectors = struct.unpack_from('<I', e, 12)[0]
            size_mb = sectors*512/1_048_576
            type_map= {0x00:"Empty",0x07:"NTFS",0x0B:"FAT32",0x0C:"FAT32x",
                       0x0E:"FAT16x",0x05:"Extended",0x82:"Linux Swap",
                       0x83:"Linux",0x8E:"LVM",0xEE:"GPT",0xEF:"EFI"}
            ptype_str  = type_map.get(ptype, f"0x{ptype:02X}")
            status_str = c("Active",   C.GREEN) if status==0x80 else c("Inactive", C.DIM)
            if ptype != 0x00:
                print(f"  {i+1:<4} {status_str:<20} {c(ptype_str, C.CYAN):<14} "
                      f"{start:<14} {sectors:<14} {c(f'{size_mb:.1f} MB', C.WHITE)}")
                partitions.append({"partition":i+1,"type":ptype_str,
                                   "start_lba":start,"sectors":sectors})
        disk_info["partitions"] = partitions

    # ── GPT ───────────────────────────────────────────────────────────────────
    gpt_off = data.find(b'EFI PART')
    if gpt_off != -1:
        section(f"GPT Header Found @ 0x{gpt_off:X}")
        try:
            if gpt_off+92 <= size:
                rev     = struct.unpack_from('<I', data, gpt_off+8)[0]
                num_pt  = struct.unpack_from('<I', data, gpt_off+80)[0]
                disk_uuid = data[gpt_off+56:gpt_off+72].hex()
                print(f"    {c('GPT Revision  :', C.CYAN)} 0x{rev:08X}")
                print(f"    {c('Num Partitions:', C.CYAN)} {num_pt}")
                print(f"    {c('Disk GUID     :', C.CYAN)} {disk_uuid}")
                disk_info["gpt"] = {"revision": f"0x{rev:X}", "num_partitions": num_pt}
        except Exception:
            pass

    # ── FAT ───────────────────────────────────────────────────────────────────
    if size >= 512:
        boot = bytes(data[:512])
        oem  = boot[3:11]
        try:
            bps  = struct.unpack_from('<H', boot, 11)[0]
            spc  = boot[13]
            if bps in (512,1024,2048,4096) and spc in (1,2,4,8,16,32,64):
                fs_type = boot[82:90].strip(b'\x00').decode('ascii', errors='replace').strip()
                if not fs_type.startswith("FAT"):          # FAT12/16 label location
                    fs_type = boot[54:62].strip(b'\x00').decode('ascii', errors='replace').strip()
                if not fs_type.startswith("FAT"):
                    raise ValueError("not FAT")
                section("FAT Filesystem Hints")
                print(f"    {c('OEM Name        :', C.CYAN)} {oem.decode('ascii','replace').strip()}")
                print(f"    {c('Bytes/Sector    :', C.CYAN)} {bps}")
                print(f"    {c('Sectors/Cluster :', C.CYAN)} {spc}")
                if fs_type:
                    print(f"    {c('FS Type Label   :', C.CYAN)} {c(fs_type, C.GREEN)}")
                disk_info["fat"] = {"oem": oem.decode('ascii','replace').strip(),
                                    "bytes_per_sector": bps, "secs_per_cluster": spc}
        except Exception:
            pass

    # ── NTFS ──────────────────────────────────────────────────────────────────
    ntfs_off = data.find(b'NTFS    ')
    if ntfs_off >= 3:
        ntfs_off -= 3          # OEM ID sits at +3 of the NTFS boot sector
        section(f"NTFS Boot Sector @ 0x{ntfs_off:X}")
        if ntfs_off+512 <= size:
            try:
                boot   = bytes(data[ntfs_off:ntfs_off+512])
                bps    = struct.unpack_from('<H', boot, 11)[0]
                spc    = boot[13]
                serial = struct.unpack_from('<Q', boot, 0x48)[0]
                print(f"    {c('Bytes/Sector  :', C.CYAN)} {bps}")
                print(f"    {c('Secs/Cluster  :', C.CYAN)} {spc}")
                print(f"    {c('Volume Serial :', C.CYAN)} {c(f'0x{serial:016X}', C.YELLOW)}")
                disk_info["ntfs"] = {"bytes_per_sector":bps,"secs_per_cluster":spc,"serial":f"0x{serial:X}"}
            except Exception:
                pass

    # ── EXT2/3/4 ──────────────────────────────────────────────────────────────
    ext_off = 1024  # EXT superblock always at 1024-byte offset
    if size > ext_off + 86:
        sb = bytes(data[ext_off:ext_off+1024])
        try:
            magic = struct.unpack_from('<H', sb, 56)[0]
            if magic == 0xEF53:
                inodes    = struct.unpack_from('<I', sb, 0)[0]
                blocks    = struct.unpack_from('<I', sb, 4)[0]
                block_sz  = 1024 << struct.unpack_from('<I', sb, 24)[0]
                rev_level = struct.unpack_from('<I', sb, 76)[0]
                section("EXT2/3/4 Superblock Found")
                print(f"    {c('Inodes   :', C.CYAN)} {inodes:,}")
                print(f"    {c('Blocks   :', C.CYAN)} {blocks:,}")
                print(f"    {c('BlockSize:', C.CYAN)} {block_sz} bytes")
                print(f"    {c('Rev Level:', C.CYAN)} {rev_level}")
                disk_info["ext"] = {"inodes":inodes,"blocks":blocks,"block_size":block_sz}
        except Exception:
            pass

    # ── LUKS / VeraCrypt / BitLocker ──────────────────────────────────────────
    enc = []
    for sig, label in [(b'LUKS\xba\xbe', "LUKS"), (b'-FVE-FS-', "BitLocker")]:
        off = data.find(sig)
        if off != -1:
            enc.append({"type": label, "offset": f"0x{off:X}"})
            print(c(f"\n  [!] ENCRYPTED VOLUME: {label} @ 0x{off:X}", C.RED+C.BOLD))
    # VeraCrypt/TrueCrypt headers are indistinguishable from random data, so
    # the only honest test is: high-entropy start + no recognised structure.
    head_ent = compute_entropy(bytes(data[:65536]))
    if not enc and head_ent > 7.95 and not any(
            k in disk_info for k in ("partitions", "gpt", "fat", "ntfs", "ext")):
        enc.append({"type": "possible VeraCrypt/TrueCrypt (heuristic)",
                    "offset": "0x0", "entropy": round(head_ent, 4)})
        print(c(f"\n  [!] POSSIBLE VeraCrypt/TrueCrypt container — first 64 KB entropy "
                f"{head_ent:.3f} with no recognisable filesystem (heuristic)", C.RED+C.BOLD))
    if enc:
        disk_info["encrypted"] = enc

    # ── Quick signature scan ───────────────────────────────────────────────────
    section("Quick File Signature Scan")
    quick_sigs = [
        (b'\xff\xd8\xff',"JPEG"),(b'\x89PNG',"PNG"),(b'%PDF',"PDF"),
        (b'PK\x03\x04',"ZIP/DOCX"),(b'\x7fELF',"ELF"),(b'MZ',"PE/EXE"),
        (b'ID3',"MP3"),(b'SQLite',"SQLite"),(b'-----BEGIN',"PEM Key"),
        (b'OggS',"OGG"),(b'fLaC',"FLAC"),
    ]
    for sig, name in quick_sigs:
        count = sum(1 for _ in find_all(data, sig, SCAN_HIT_CAP))
        if count > 0:
            first = data.find(sig)
            clr   = C.RED if "Key" in name else C.GREEN
            print(f"    {c('[✔]', C.GREEN)} {c(name, clr):<22} {c(str(count), C.WHITE)} hit(s) — "
                  f"first @ {c(f'0x{first:X}', C.DIM)}")

    do_carve = input(c("\n[?] Carve files from image? (Y/N): ", C.YELLOW)).strip().upper()
    if do_carve == "Y":
        out_dir = session.new_out_dir("ocarve_disk")
        session.reset_dedup()
        all_carved = []; file_idx = 0
        all_sigs   = session.get_all_sigs()
        prog       = ProgressBar(len(all_sigs), "  Carving")
        for i, sig in enumerate(all_sigs):
            prog.update(i+1)
            if not contains(data, sig[2]): continue
            found = session.carve_file(data, sig, out_dir, file_idx)
            file_idx += len(found); all_carved.extend(found)
            if found and session.verbose:
                clr = CAT_COLORS.get(sig[0], C.WHITE)
                for f in found:
                    print(f"\n  {c('[✔]', C.GREEN)} {c(f['type'], clr):<26} "
                          f"{c(f['size_human'], C.WHITE)} @ {c(f['offset'], C.DIM)}")
        prog.done()
        CarveSession.write_manifest(out_dir, all_carved)
        print(c(f"\n  [✔] Carved {len(all_carved)} files → {out_dir}/", C.GREEN+C.BOLD))
        disk_info["carved"] = len(all_carved)
        disk_info["files"]  = all_carved

    CarveSession.export_report(disk_info, "ocarve_disk")
