from __future__ import annotations

from .app import MAX_PER_SIG
import collections
import os
from pathlib import Path

from .app import C, ProgressBar, c, contains, human_size, print_header, section
from .session import CarveSession
from .signatures import CAT_COLORS

def module_auto_carve(session: CarveSession):
    print_header("Auto Carve — All File Types")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    out_dir = session.new_out_dir(f"ocarve_{Path(fpath).stem}")
    session.reset_dedup()
    print(c(f"\n  [*] Output directory: {out_dir}", C.YELLOW))

    all_sigs    = session.get_all_sigs()
    all_carved  = []
    by_category = collections.defaultdict(list)
    file_idx    = 0
    prog        = ProgressBar(len(all_sigs), "  Scanning sigs")

    for i, sig in enumerate(all_sigs):
        cat = sig[0]
        prog.update(i+1)
        if not contains(data, sig[2]): continue
        found = session.carve_file(data, sig, out_dir, file_idx)
        if found:
            file_idx += len(found)
            all_carved.extend(found)
            for f in found: by_category[cat].append(f)
            if session.verbose:
                clr = CAT_COLORS.get(cat, C.WHITE)
                for f in found:
                    print(f"\n  {c('[✔]', C.GREEN)} {c(f['type'], clr):<30} "
                          f"{c(f['size_human'], C.WHITE):<10} "
                          f"@ {c(f['offset'], C.DIM)}  "
                          f"{c(f['state'], C.GREEN if f['state'] == 'complete' else C.YELLOW)}  "
                          f"MD5:{c(f['md5'][:12]+'…', C.DIM)}")
    prog.done()
    CarveSession.write_manifest(out_dir, all_carved)

    # Summary
    print(); print(c("─"*62, C.CYAN))
    section("Carving Summary")
    print(f"    {c('Source File  :', C.CYAN)} {os.path.basename(fpath)}")
    print(f"    {c('Source Size  :', C.CYAN)} {human_size(len(data))}")
    print(f"    {c('Signatures   :', C.CYAN)} {len(all_sigs)}")
    print(f"    {c('Total Carved :', C.CYAN)} {c(str(len(all_carved)), C.GREEN+C.BOLD)} files")
    whole = sum(f["state"] == "complete" for f in all_carved)
    print(f"    {c('Complete     :', C.CYAN)} {whole}  (the rest is cut, damaged or has no readable end)")
    if session.capped:
        print(c(f"    [!] Limit of {MAX_PER_SIG} files reached for: {', '.join(session.capped)}", C.YELLOW))
    print(f"    {c('Deduplication:', C.CYAN)} {'on' if session.dedup else 'off'}")
    print(f"    {c('Output Dir   :', C.CYAN)} {out_dir}/")
    print()

    if by_category:
        print(c("  ┌─ Files by Category", C.YELLOW+C.BOLD))
        for cat, files in sorted(by_category.items()):
            clr        = CAT_COLORS.get(cat, C.WHITE)
            total_size = sum(f["size"] for f in files)
            print(f"    {c(cat, clr):<18} {c(str(len(files))+' files', C.WHITE):<14} "
                  f"{c(human_size(total_size), C.DIM)}")

    crypto_files = by_category.get("crypto", [])
    if crypto_files:
        print(); print(c("  [!] CRYPTO MATERIAL FOUND!", C.RED+C.BOLD))
        for f in crypto_files:
            print(f"    {c('→', C.RED)} {c(f['type'], C.RED+C.BOLD)} "
                  f"@ {c(f['offset'], C.YELLOW)} — {f['file']}")

    report = {
        "source": fpath, "size": len(data),
        "size_human": human_size(len(data)),
        "total_carved": len(all_carved), "complete": whole,
        "limit_reached": ", ".join(session.capped) or "no", "output_dir": out_dir,
        "by_category": {cat: len(fs) for cat, fs in by_category.items()},
        "files": all_carved,
    }
    CarveSession.export_report(report, f"ocarve_{Path(fpath).stem}")
