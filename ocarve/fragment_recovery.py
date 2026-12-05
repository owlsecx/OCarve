from __future__ import annotations

import os
import re

from .app import C, ProgressBar, c, compute_entropy, hash_bytes, human_size, print_header
from .session import CarveSession
from .signatures import CAT_COLORS, EXT_MAP
from .metadata import extract_metadata
from .validators import NON_CARVABLE, ZIP_NAMES, derive_size, zip_eocd_extra

def module_fragment(session: CarveSession):
    print_header("Fragment Recovery — Recover Partial / Truncated Files")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    print(c("\n  [*] Searching for file fragments...\n", C.YELLOW))

    out_dir   = session.new_out_dir("ocarve_fragments")
    fragments = []

    priority_sigs = [s for s in session.get_all_sigs()
                     if s[0] in ("crypto","executable","document","database","media")]
    prog = ProgressBar(len(priority_sigs), "  Scanning")

    for idx_s, sig in enumerate(priority_sigs):
        prog.update(idx_s+1)
        cat, name, header, footer, max_size, method = sig
        pos   = 0
        count = 0
        while count < 20:
            idx = data.find(header, pos)
            if idx == -1: break

            if name in NON_CARVABLE:
                break
            end_idx = None
            exact   = derive_size(data, idx, name, max_size)
            if footer and exact is None:
                end_idx = data.find(footer, idx+len(header), idx+max_size)
                if end_idx == -1:
                    end_idx = None          # footer missing → truncated fragment

            if exact is not None:
                chunk_size = exact
                status     = "COMPLETE"
            elif end_idx is not None:
                extra      = zip_eocd_extra(data, end_idx) if name in ZIP_NAMES else 0
                chunk_size = min(end_idx+len(footer)+extra-idx, max_size)
                status     = "COMPLETE"
            else:
                chunk_size = min(max_size, len(data)-idx)
                status     = "FRAGMENT"

            if chunk_size < 8:
                pos = idx+1; continue

            chunk = data[idx:idx+chunk_size]
            ext   = EXT_MAP.get(name, ".bin")
            safe  = re.sub(r'[^\w\-.]', '_', name.lower().split('/')[0])
            fname = os.path.join(
                out_dir,
                f"frag_{len(fragments)+1:04d}_{safe}_{status.lower()}{ext}")

            try:
                with open(fname, "wb") as f:
                    f.write(chunk)
            except OSError as e:
                print(c(f"\n  [✘] Write failed ({fname}): {e}", C.RED))
                pos = idx+1; continue

            h = hash_bytes(chunk)
            fragments.append({
                "file": fname, "type": name, "category": cat,
                "status": status, "offset": f"0x{idx:08X}",
                "size": len(chunk), "size_human": human_size(len(chunk)),
                "sha256": h["sha256"], "md5": h["md5"],
                "entropy": round(compute_entropy(chunk[:4096]), 3),
                "metadata": extract_metadata(chunk, name),
            })

            clr  = C.GREEN if status == "COMPLETE" else C.YELLOW
            flag = c(f"[{status}]", clr+C.BOLD)
            if session.verbose:
                print(f"\n  {flag:<24} {c(name, CAT_COLORS.get(cat, C.WHITE)):<26} "
                      f"{c(human_size(len(chunk)), C.WHITE):<10} @ {c(f'0x{idx:X}', C.DIM)}")

            pos   = idx+1; count += 1
    prog.done()

    CarveSession.write_manifest(out_dir, fragments)
    complete = [f for f in fragments if f["status"] == "COMPLETE"]
    frags    = [f for f in fragments if f["status"] == "FRAGMENT"]
    print()
    print(c(f"  [✔] Complete : {len(complete)}", C.GREEN+C.BOLD))
    print(c(f"  [!] Fragments: {len(frags)}",    C.YELLOW+C.BOLD))
    print(c(f"  Output → {out_dir}/", C.DIM))

    CarveSession.export_report({
        "source": fpath, "complete_files": len(complete),
        "fragments": len(frags), "output_dir": out_dir,
        "files": fragments,
    }, "ocarve_fragments")
