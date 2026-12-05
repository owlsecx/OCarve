from __future__ import annotations

import collections

from .app import C, DEEP_HIT_CAP, ProgressBar, c, contains, find_all, human_size, print_header, section
from .session import CarveSession
from .signatures import CAT_COLORS

def module_deep_scan(session: CarveSession):
    print_header("Deep Scan — All Signatures with Details")
    path = input(c("\n[»] Target file path: ", C.CYAN)).strip()
    data, fpath = CarveSession.read_binary(path)
    if data is None: return

    all_sigs = session.get_all_sigs()
    print(c(f"\n  [*] Deep scanning {human_size(len(data))} "
            f"with {len(all_sigs)} signatures...\n", C.YELLOW))

    hits = []
    prog = ProgressBar(len(all_sigs), "  Scanning")
    for i, sig in enumerate(all_sigs):
        prog.update(i+1)
        cat, name, header = sig[0], sig[1], sig[2]
        for idx in find_all(data, header, DEEP_HIT_CAP):
            hits.append({
                "offset":     f"0x{idx:08X}",
                "offset_dec": idx,
                "category":   cat,
                "type":       name,
                "header_hex": header.hex(),
                "context":    bytes(data[idx:idx+32]).hex(),
            })
    prog.done()

    hits.sort(key=lambda x: x["offset_dec"])
    by_cat = collections.Counter(h["category"] for h in hits)

    section(f"Signature Hits: {len(hits)}")
    print(f"  {c('OFFSET', C.DIM):<14} {c('CATEGORY', C.DIM):<16} "
          f"{c('TYPE', C.DIM):<30} {c('CONTEXT HEX', C.DIM)}")
    print(c("  " + "─"*72, C.DIM))
    for hit in hits[:200]:
        clr = CAT_COLORS.get(hit["category"], C.WHITE)
        print(f"  {c(hit['offset'], C.CYAN):<14} "
              f"{c(hit['category'], clr):<16} "
              f"{c(hit['type'], C.WHITE):<30} "
              f"{c(hit['context'][:24], C.DIM)}")
    if len(hits) > 200:
        print(c(f"  … and {len(hits)-200} more", C.DIM))

    section("Hits by Category")
    for cat, count in by_cat.most_common():
        clr = CAT_COLORS.get(cat, C.WHITE)
        bar = "█" * min(count*2, 30)
        print(f"    {c(cat, clr):<18} {c(str(count), C.WHITE):<6} {c(bar, C.DIM)}")

    print()
    do_carve = input(c("[?] Carve detected files? (Y/N): ", C.YELLOW)).strip().upper()
    if do_carve == "Y":
        out_dir    = session.new_out_dir("ocarve_deep")
        session.reset_dedup()
        all_carved = []; file_idx = 0
        for sig in all_sigs:
            if not contains(data, sig[2]): continue
            found = session.carve_file(data, sig, out_dir, file_idx)
            file_idx += len(found); all_carved.extend(found)
        CarveSession.write_manifest(out_dir, all_carved)
        print(c(f"\n  [✔] Carved {len(all_carved)} files → {out_dir}/", C.GREEN+C.BOLD))
        hits_data = {"carved": all_carved}
    else:
        hits_data = {}

    CarveSession.export_report({
        "source": fpath, "total_hits": len(hits),
        "hits_by_category": dict(by_cat),
        "hits": hits[:2000], **hits_data
    }, "ocarve_deep")
